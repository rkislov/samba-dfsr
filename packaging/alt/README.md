# Samba DFS-R для ALT Linux p11

Пакет `samba-dfsr` устанавливает контроллер домена и библиотеки в `/opt/samba-dfsr`. Пакет `samba-dfsr-tools` содержит штатную команду `/opt/samba-dfsr/bin/samba-tool` и ссылку `/usr/bin/samba-tool-dfsr`. Устанавливайте оба RPM одного выпуска для архитектуры вашей системы.

```sh
apt-get install ./samba-dfsr-4.25.2-alt1.dfsr3.*rpm ./samba-dfsr-tools-4.25.2-alt1.dfsr3.*rpm
samba-tool-dfsr domain dfsr sync --help
```

Перед запуском создайте или настройте AD DC этой сборки. Его конфигурация находится в `/opt/samba-dfsr/etc/smb.conf`. Службы штатного DC и этого экземпляра используют одни и те же сетевые порты. Управляйте ими как отдельными экземплярами с собственными базами. Для источника включите `+frstrans` в параметре `dcerpc endpoint servers` и укажите `dfsr:source = yes` в файловом ресурсе, путь которого совпадает с подпиской в AD. Для репликации нужны включённая подписка DFS-R и соединение с партнёром.

```sh
systemctl start samba-dfsr-dc.service
samba-tool-dfsr domain dfsr sync -P
systemctl enable --now samba-dfsr-pull.service
```

Для сборки из текущего коммита установите Docker и Git. Команды создают бинарные и исходный RPM в каталоге `out`.

```sh
mkdir -p input out
git archive --format=tar.gz --prefix=samba-dfsr-4.25.2/ HEAD >input/samba-dfsr-4.25.2.tar.gz
docker run --rm -v "$PWD:/src:ro" -v "$PWD/input:/input:ro" -v "$PWD/out:/out" alt:p11 bash /src/packaging/alt/build-container.sh
docker run --rm -v "$PWD:/src:ro" -v "$PWD/out:/out:ro" alt:p11 bash /src/packaging/alt/test-install.sh
```

Перед полной сборкой контейнер проверяет небольшой тестовый RPM: штатная проверка ALT должна отклонить абсолютные пути в ELF и принять пути относительно `$ORIGIN`. Проверка установки сначала запускает команды форка и загружает нативный модуль DFS-R в чистом контейнере, затем повторяет это рядом со штатным Samba DC. Она не запускает контроллер домена и не проверяет репликацию Windows.

При отправке тега вида `v4.25.2-dfsr3`, соответствующего версии и выпуску в spec, workflow публикует экспериментальный релиз только после успешной сборки и проверки установки на обеих архитектурах. Ручной запуск только сохраняет артефакты сборки.

В выпуске `alt1.dfsr3` генератор RPM пропускает только неявные Python-зависимости, которые уже удовлетворены файлами в частном каталоге форка. При этом пакет не рекламирует эти модули для системного Python, а `samba-dfsr-tools` сохраняет точную зависимость от своей версии `samba-dfsr`. Проверка установки загружает модуль ключевых данных и расширение LDB из префикса форка.
