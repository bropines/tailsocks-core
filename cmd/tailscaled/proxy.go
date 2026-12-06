// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_outboundproxy

// HTTP proxy code

package main

import (
	"context"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"strings"

	"tailscale.com/feature"
	"tailscale.com/net/proxymux"
	"tailscale.com/net/socks5"
	"tailscale.com/net/tsdial"
	"tailscale.com/types/logger"
)

func init() {
	hookRegisterOutboundProxyFlags.Set(registerOutboundProxyFlags)
	hookOutboundProxyListen.Set(outboundProxyListen)
}

func registerOutboundProxyFlags() {
	flag.StringVar(&args.socksAddr, "socks5-server", "", `optional [ip]:port to run a SOCK5 server (e.g. "localhost:1080")`)
	flag.StringVar(&args.httpProxyAddr, "outbound-http-proxy-listen", "", `optional [ip]:port to run an outbound HTTP proxy (e.g. "localhost:8080")`)
}

// outboundProxyListen creates listeners for local SOCKS and HTTP proxies, if
// the respective addresses are not empty. args.socksAddr and args.httpProxyAddr
// can be the same, in which case the SOCKS5 Listener will receive connections
// that look like they're speaking SOCKS and httpListener will receive
// everything else.
//
// socksListener and httpListener can be nil, if their respective addrs are
// empty.
//
// The returned func closes over those two (possibly nil) listeners and
// starts the respective servers on the listener when called.
func outboundProxyListen() proxyStartFunc {
	socksAddr, httpAddr := args.socksAddr, args.httpProxyAddr

	// TailSocks desktop: see lan_proxy.go. Not envknob: it logs the values.
	lan, err := parseLANConfig(os.Getenv("TS_LAN_PROXY"), os.Getenv("TS_SOCKS5_PASS"))
	if err != nil {
		log.Fatalf("proxies: %v", err)
	}

	if httpAddr != "" { // before anything listens
		if err := checkProxyAuth(httpProxyCredentials()); err != nil {
			log.Fatalf("HTTP proxy: %v", err)
		}
	}

	if socksAddr == httpAddr && socksAddr != "" && !strings.HasSuffix(socksAddr, ":0") {
		ln, err := listenLoopback(socksAddr)
		if err != nil {
			log.Fatalf("proxy listener: %v", err)
		}
		socksListener, httpListener := proxymux.SplitSOCKSAndHTTP(ln)
		return mkProxyStartFunc(socksListener, httpListener, lan)
	}

	var socksListener, httpListener net.Listener
	if socksAddr != "" {
		socksListener, err = listenLoopback(socksAddr)
		if err != nil {
			log.Fatalf("SOCKS5 listener: %v", err)
		}
		if strings.HasSuffix(socksAddr, ":0") {
			// Log kernel-selected port number so integration tests
			// can find it portably.
			log.Printf("SOCKS5 listening on %v", socksListener.Addr())
		}
	}
	if httpAddr != "" {
		httpListener, err = listenLoopback(httpAddr)
		if err != nil {
			log.Fatalf("HTTP proxy listener: %v", err)
		}
		if strings.HasSuffix(httpAddr, ":0") {
			// Log kernel-selected port number so integration tests
			// can find it portably.
			log.Printf("HTTP proxy listening on %v", httpListener.Addr())
		}
	}

	return mkProxyStartFunc(socksListener, httpListener, lan)
}

func mkProxyStartFunc(socksListener, httpListener net.Listener, lan *lanConfig) proxyStartFunc {
	return func(logf logger.Logf, dialer *tsdial.Dialer) {
		var addrs []string
		var lanHTTP *http.Server // TailSocks desktop: the same proxies, see lan_proxy.go
		var lanSOCKS *socks5.Server
		var lanPorts [2]uint16
		if httpListener != nil {
			var hs *http.Server
			hs, lanHTTP = newHTTPProxy(logf, httpListener, dialer)
			lanPorts[1] = listenerPort(httpListener.Addr())
			go func() {
				log.Fatalf("HTTP proxy exited: %v", hs.Serve(httpListener))
			}()
			addrs = append(addrs, httpListener.Addr().String())
		}
		if socksListener != nil {
			ss := newSOCKSProxy(logf, socksListener, dialer)
			lanSOCKS = ss
			lanPorts[0] = listenerPort(socksListener.Addr())
			ownUDPRelays.socks.Store(uint32(listenerPort(socksListener.Addr())))
			go func() {
				log.Fatalf("SOCKS5 server exited: %v", ss.Serve(socksListener))
			}()
			addrs = append(addrs, socksListener.Addr().String())
		}
		if set, ok := feature.HookProxySetSelfProxy.GetOk(); ok {
			set(addrs...)
		}
		if lan != nil {
			p := newLANProxy(logger.WithPrefix(logf, "lan proxy: "), lan, lanPorts[0], lanPorts[1], func(socksLn, httpLn net.Listener) {
				if socksLn != nil {
					go lanSOCKS.Serve(socksLn) // until it is closed
				}
				if httpLn != nil {
					go lanHTTP.Serve(httpLn)
				}
			})
			ownLANProxy.Store(p)
			p.start(dialer.NetMon())
		}
	}
}

// newHTTPProxy returns the HTTP proxy for ln. TailSocks desktop: lan is the
// same one for the clients of lan_proxy.go.
func newHTTPProxy(logf logger.Logf, ln net.Listener, dialer *tsdial.Dialer) (local, lan *http.Server) {
	peers := newProxyPeers(logger.WithPrefix(logf, "http proxy: "), ln)
	proxy := httpProxyHandler(guardProxyDial(ln, dialer.UserDial),
		newProxyTransports(ln, dialer, dialer.UserDial))
	// Not envknob: it logs the values. The peers' check comes first, so
	// a closed proxy tells a peer nothing about the password.
	user, pass := httpProxyCredentials()
	h := peers.handler(requireProxyAuth(user, pass, proxy))
	// The local network always gives the password, also when
	// TS_HTTP_PROXY_AUTH=0 leaves the local proxy without one: parseLANConfig
	// needs it.
	lanH := peers.handler(requireProxyAuth(os.Getenv("TS_SOCKS5_USER"), os.Getenv("TS_SOCKS5_PASS"), proxy))
	return &http.Server{Handler: h, ConnContext: httpConnContext}, newLANHTTP(lanH)
}

// newSOCKSProxy returns the SOCKS5 proxy for ln. TailSocks desktop: it also
// serves the clients of lan_proxy.go.
func newSOCKSProxy(logf logger.Logf, ln net.Listener, dialer *tsdial.Dialer) *socks5.Server {
	return &socks5.Server{
		Username: os.Getenv("TS_SOCKS5_USER"),
		Password: os.Getenv("TS_SOCKS5_PASS"),
		Logf:     logger.WithPrefix(logf, "socks5: "),
		Dialer:   ownUDPRelays.guardDial(guardProxyDial(ln, dialer.UserDial)),

		UDPSender:   ownUDPRelays.sender,
		OnUDPListen: ownUDPRelays.opened,
		UDPContext:  proxyUDPContext,
		UDPBindAddr: proxyUDPBindAddr,
		Admit:       newProxyPeers(logger.WithPrefix(logf, "socks5: "), ln).admit,
		UDPListen:   proxyUDPListen,
	}
}

// httpProxyHandler returns an HTTP proxy http.Handler using the
// provided backend dialer. TailSocks: requests other than CONNECT go over
// transport, which dials with it.
func httpProxyHandler(dialer func(ctx context.Context, netw, addr string) (net.Conn, error), transport http.RoundTripper) http.Handler {
	rp := &httputil.ReverseProxy{
		Director:  func(r *http.Request) {}, // no change
		Transport: transport,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" {
			backURL := r.RequestURI
			if strings.HasPrefix(backURL, "/") || backURL == "*" {
				http.Error(w, "bogus RequestURI; must be absolute URL or CONNECT", 400)
				return
			}
			rp.ServeHTTP(w, r)
			return
		}

		// CONNECT support:

		dst := r.RequestURI
		c, err := dialer(r.Context(), "tcp", dst)
		if err != nil {
			w.Header().Set("Tailscale-Connect-Error", err.Error())
			http.Error(w, err.Error(), 500)
			return
		}
		defer c.Close()

		cc, ccbuf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		defer cc.Close()

		io.WriteString(cc, "HTTP/1.1 200 OK\r\n\r\n")

		var clientSrc io.Reader = ccbuf
		if ccbuf.Reader.Buffered() == 0 {
			// In the common case (with no
			// buffered data), read directly from
			// the underlying client connection to
			// save some memory, letting the
			// bufio.Reader/Writer get GC'ed.
			clientSrc = cc
		}

		errc := make(chan error, 1)
		go func() {
			_, err := io.Copy(cc, c)
			errc <- err
		}()
		go func() {
			_, err := io.Copy(c, clientSrc)
			errc <- err
		}()
		<-errc
	})
}
