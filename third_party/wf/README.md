# wf (копия с выравниванием арены)

Копия `github.com/tailscale/wf` версии `v0.0.0-20240214030419-6fbb0a674ee6` (та же, что в `go.mod`
Tailscale), лицензия BSD в `LICENSE`. `go/go.mod` подключает её через `replace`, ядро — патч
`patches/desktop/99k-wf-aligned-arena.patch` (там такая же копия в `third_party/wf`).

Взяты только файлы библиотеки и её тест. Не взяты `cmd/wfpcli`, `generators`, `generate.go`, `tooldeps.go`,
`check_license_headers.sh` и `.github`. Код библиотеки не менялся, кроме:

- `malloc.go`: `arena.Alloc` выравнивает начало и размер каждого куска на размер указателя (8 на amd64 и arm64).
  Раньше после строки или блока нечётной длины следующая структура лежала по невыровненному адресу. Когда у GC
  включён write barrier, копирование структуры с указателями туда (`*ret = fwpmFilter0{...}` в `toFilter0`)
  кончается `throw("bulkBarrierPreWrite: unaligned arguments")`, и процесс падает. `grow()` тоже начинает с
  выровненного адреса: `LocalAlloc` и так даёт выровненную память, проверка только на всякий случай.
- `internal/arenaalign`: сама арифметика выравнивания, чтобы её тест шёл на любой ОС.
- Тесты `malloc_windows_test.go` (только Windows) и `internal/arenaalign/align_test.go`.

`toUint16` ставит длину среза по `len(s)` (байты UTF-8), а не по числу кодов UTF-16. Память это не портит: `copy`
пишет не больше выделенного, а последний ноль уже есть, потому что `LocalAlloc(LPTR)` обнуляет память и арена
её не переиспользует. Поэтому это не исправлено.
