VERDICT: PASS
ROUND: 1

# Критерии

| # | Критерий | Итог | Доказательство |
| --- | --- | --- | --- |
| 1 | plan.md прочитан целиком, 8 замечаний AUD-001…AUD-008 присутствуют | PASS | 162 строки, разделы AUD-001 (стр. 29), AUD-002 (38), AUD-003 (47), AUD-004 (55), AUD-005 (62), AUD-006 (70), AUD-007 (77), AUD-008 (84); SHA256 plan.md = 8174C6EF…CBBECF |
| 2 | AUD-001: аргументы 4 и 5 перепутаны, порядок в документации верен | PASS | SDK `C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\um\iphlpapi.h`: `pUdpTable, pdwSize, bOrder, ulAf, UDP_TABLE_CLASS TableClass, ULONG Reserved`. Код: `GetExtendedUdpTable(None, byref(size), False, UDP_TABLE_OWNER_PID, AF_INET, 0)` — т.е. ulAf=1, TableClass=2. Подтверждено. |
| 3 | AUD-001: последствие (пустой UDP, отсутствие диагностики) | PASS (с уточнением) | `shared\Iprtrmib.h:172-176`: `UDP_TABLE_BASIC, UDP_TABLE_OWNER_PID, UDP_TABLE_OWNER_MODULE`. Живой замер (python ctypes, iphlpapi): `(False,1,2,0)` → `rc=87` (ERROR_INVALID_PARAMETER), `size=0`; `(False,2,1,0)` → `rc=122`, затем `rc=0`, 79 записей. То есть вызов отклоняется целиком: не «другая таблица», а никакой; `ret != 0 → []` в коде подтверждается. |
| 4 | AUD-002: у Get-DnsClientCache нет PID; следствия (перезапись IP→домен, пропуск закэшированного, имена вместо diff) | PASS | `Get-DnsClientCache -RecordName * \| Select-Object -First 1 \| Get-Member` → Caption, Data, DataLength, Description, ElementName, Entry, InstanceID, Name, PSComputerName, Section, Status, TimeToLive, Type. Ни PID, ни процесса. Код: `ip_map[ip_val] = name` (одно имя на IP), `new_names = current_names - self.dns_cache_names`, baseline снимается в Start. |
| 5 | AUD-003: повторный Start при живом потоке, Stop только ставит флаг | PASS | `stop_monitoring()`: только `self.monitoring = False` + кнопки. `start_monitoring()`: `self.monitoring = True` и `threading.Thread(...).start()` без проверки `self.monitor_thread`/`is_alive()`; рабочий путь вызывает `self.var_children.get()` (`_update_tracked_pids`) и `self.root.after(...)`. |
| 6 | AUD-004: синхронный DNS в GUI-потоке, 10+10+10, gethostbyaddr без таймаута, интервал inf/nan | PASS | Start: `_refresh_dns_map()` → `get_dns_cache_ipmap()` = 2× `subprocess.run(..., timeout=10)`; затем `get_dns_cache_entries()` = ещё 1× `timeout=10`. `resolve_ip()`: `socket.gethostbyaddr(ip)` без таймаута. `time.sleep(self.interval)` вне `try`. Замер Python 3.14: `max(0.3, inf)=inf`, `time.sleep(inf)` → `OverflowError: timestamp out of range`, т.е. поток умирает; `max(0.3, nan)=0.3` (nan не ломает — plan этого и не утверждает). |
| 7 | AUD-005: ключи без PID и local endpoint, Clear сбрасывает DNS-базу | PASS | TCP: `key = f"{rip}:{rport}"`; UDP: `key = f"U:{u['local_addr']}:{u['local_port']}"` — PID нет. В `start_monitoring()` нет сброса `seen_connections/seen_domains/ip_to_domain`. `clear_log()`: `self.dns_cache_names = set()` → следующий проход считает весь кэш новым. |
| 8 | AUD-006: `except: pass`, нет проверки returncode, парсинг Format-Table/List | PASS | `except Exception: pass` в `get_all_tcp_connections`, `get_all_udp_endpoints`, `get_dns_cache_ipmap`, `get_dns_cache_entries`, `resolve_ip`; `subprocess.run(...)` нигде не проверяет `returncode`/`stderr`; DNS парсится `re.split(r'\s{2,}', line)` из `Format-Table -AutoSize -Wrap` и по префиксам `Name/Type/Data` из `Format-List`. Наблюдаемый вывод на этой машине подтверждает риск переноса строк (`Select-Object -First 4 \| Format-Table` дал строки-продолжения с пустым Name). |
| 9 | AUD-007: IPv4/ESTABLISHED, UDP только локальный endpoint | PASS | `get_all_tcp_connections`: `if state != "ESTABLISHED": continue`, `if ":" not in remote or "]" in remote: continue`; `get_all_udp_endpoints` возвращает `pid/local_addr/local_port`, remote нет; `_update_stats` считает уникальные ключи. |
| 10 | AUD-008: `log_file` не открывается, экспорт только множеств | PASS | `self.log_file = None` в `__init__`, других присваиваний нет; `export_log()` пишет `seen_domains`, `ip_to_domain`, `seen_connections`; `_check_dns()` пишет строки, но `seen_domains` не пополняет; `len(new_map)` логируется как «+N» независимо от пересечения ключей. |
| 11 | Фактические ошибки в AUD-001…AUD-008 отсутствуют | PASS | Все цитаты кода, имена функций, аргументы, ключи и обработка ошибок совпали дословно; ни одно замечание не опровергнуто. Пропуски ниже — дополнения, выводы и приоритеты не меняют. |
| 12 | Границы задачи (исходники, plan.md, зависимости, GUI не тронуты) | PASS | Изменён только verdict.md; plan.md hash до и после совпадает, .py в проекте нет, GUI/зависимости не запускались. |

# Регресс

- Git: `git -C Y:\DSH\Projects\ConnectMonitor status --porcelain` → `fatal: not a git repository` (exit 1), как и записано в plan.md:19; сравнение дерева через Git невозможно.
- Состав проекта до review: только `.dsh` (chat-stats, code-map, tasks). `*.py` не найдено (`glob '**/*.py'` → No files found), тестов/манифестов/сборки нет — совпадает с plan.md:16.
- CODE-MAP.md: «Файлов: 0; определений: 0; частей: 0» — совпадает с plan.md:15.
- Секретов, отладочных файлов, `_new/_old/_backup` в рабочей папке нет; временных файлов ревизия не создавала (проба API — inline, без файлов).
- Соседнее поведение: разбор `netstat -ano` и `nslookup` на этой машине (ru-RU) даёт англоязычные `ESTABLISHED` и `Name:`, т.е. фильтр состояний работает; локализационного дефекта не обнаружено.
- plan.md не изменялся: SHA256 8174C6EF824CA4EEED8EFBFE896377E759AC6CF5F770A20DAE74572070CBBECF до и после.

# Findings

Все 8 замечаний подтверждены. Ниже — только дополнения (не опровергают выводы, но их стоит внести при следующей правке плана).

- [medium] plan.md:39-42, 72 — пропущен дефект `resolve_ip()`: условие `if "name =" in line.lower()` не совпадает с выводом `nslookup`, который печатает `Name:    localhost` (проверено локально: строки `Name:` без `=`). Ветка `nslookup` — мёртвый код, PTR-фолбэк не срабатывает никогда; plan говорит только о таймауте nslookup (стр. 59) и о том, что PTR не доказывает hostname. Минимально: добавить в AUD-006 (ненадёжный разбор внешнего формата) и в AUD-002 одной строкой.
- [low] plan.md:34 — AUD-001 не уточняет исход: вызов отклоняется с `ERROR_INVALID_PARAMETER` (87) при `ulAf=1`, т.е. UDP-вкладка пуста всегда, а не «запрашивается другая таблица». Замер: `rc=87, size=0`. Также не сказано, что 5-й аргумент `2` = `UDP_TABLE_OWNER_MODULE` (`Iprtrmib.h:172-176`), а её строка `MIB_UDPROW_OWNER_MODULE` (`udpmib.h:64-77`) — 160 байт (3×DWORD + LARGE_INTEGER + flags + 16×ULONGLONG) против 12-байтной `MIB_UDPOWNER_PID` в коде: при частичном исправлении (поправить только семейство) буфер разберётся мусором. Минимально: одна фраза в AUD-001 и в критерий приёмки (стр. 132).
- [low] plan.md:99 — `get_child_pids()` без множества посещённых и без предела глубины, на каждом уровне рекурсии полный `psutil.process_iter`; вызывается из рабочего цикла каждый интервал. Итог: O(n·глубина) полных сканов процессов и теоретический бесконечный цикл при переиспользовании PID (ppid может указывать на переиспользованный PID). Минимально: строка в AUD-004/BUG-06.
- [low] plan.md:64-67 — AUD-005 не отмечает неограниченный рост `seen_connections`/`seen_domains`/`ip_to_domain` за длинное наблюдение (память), только семантику счётчиков.
- [low] plan.md:35 — рекомендация «проверять коды первого и второго вызовов» не учитывает, что при `ctypes.windll` без `use_last_error=True` код ошибки недоступен (`ctypes.get_last_error()` вернёт 0); `argtypes/restype` упомянуты, `use_last_error` — нет.
- [low] plan.md:55 — ссылка AUD-004 на BUG-05 неточна по смыслу правила: BUG-05 про ошибки и ресурсы, а таймауты/отмена/блокировка главного потока — BUG-06 (ср. AUD-003). Фактов кода не касается.

# Не проверено

- Точный вывод `code-nav files '.py'` (инструмент `code-nav` в этой сессии недоступен); отсутствие `.py` подтверждено независимо (`glob`, обход дерева).
- Поведение GUI, реальные задержки PowerShell/resolver, права администратора: запуск приложения запрещён условием задачи; все оценки времени в plan.md — сумма заданных таймаутов, что plan.md честно и оговаривает.
- Полные тексты правил навыка проверялись только по идентификаторам и формулировкам в `clean-code-reference.md` (строки 176, 180, 192, 195, 243-245, 258); применимость BUG-04 к AUD-005/AUD-008 — вопрос трактовки, не факта.
- Коды возврата `GetExtendedUdpTable` измерены на одной машине (Windows, 64-бит, ru-RU) — на другой версии Windows код может отличаться, но отклонение вызова при `ulAf=1` следует из контракта API.
- Отсутствие Git-репозитория не позволило механически доказать неизменность чужих служебных файлов; сравнение сделано по снимку дерева и хешу plan.md.
