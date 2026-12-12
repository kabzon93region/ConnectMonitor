# CODE-AUDIT/1

## Основание
Статическое ревью C#-версии решения [ConnectMonitor](../../../ConnectMonitor.slnx): читаемость, структура, переиспользование, связи и типы. Рабочий корень — ConnectMonitor. «Блейзинг» здесь трактую как локальную чистку кода без смены поведения. Основание: [правила проекта](../../../AGENTS.md), манифесты пяти проектов и полный текст применимых правил справочника чистого кода. Корневого README нет; [план миграции](../../../docs/superpowers/plans/2026-11-30-connectmonitor-csharp-migration.md#L1-L36) использован как контекст, не как доказательство работы кода.

## Охват
- Прочитаны 45 собственных файлов C#: 14 в Core, 6 в Windows, 3 в App, по 11 в тестах и инструментах проверок. Проверены связи пяти проектов по решению и манифестам. Подробные сценарии ниже относятся только к предлагаемым изменениям.
- Проверены оформление, имена и комментарии, границы функций, повторение правил, владельцы состояния, типы и порядок передачи, договоры и покрытие затронутых маршрутов. Внешние потребители библиотечных точек входа не устанавливались; публичные входы не меняются.
- Python-версия, установщик, скрипты выпуска, сторонние материалы, `obj`, `bin`, бинарники и кеши вне среза. Функциональность, требования и безопасность не аудировались. Проект, сборка, тесты и замеры не запускались.

## Качество кода
Читаемость: типы наблюдений и причины фильтрации видны; в цикле сбора правила подсчёта загораживают основной маршрут данных.
Структура: ядро, Windows-источники и окно разделены; три локальных места можно упростить, не двигая границы проектов.
Переиспользование: журнал уже задаёт формат одной строки; сборка пакета строк и проверка заголовка таблиц всё ещё продублированы. Существующий класс опроса не подтверждён как взаимозаменяемый со сканированием окна.

### AUD-001 — Исправить — FLOW-01, FLOW-02
Место: [цикл сбора и обновление диагностики](../../../src/ConnectMonitor.Core/MonitorSession.cs#L674-L732).
Факт: основной цикл в одном блоке читает снимок, разбирает ветки учёта TCP/UDP, затем передаёт снимок журналу. Учёт возвращённого снимка имеет самостоятельную цель.
Последствие: при чтении цикла трудно сразу увидеть порядок «снимок → диагностика → журнал» и отличить частичный результат от исключения источника.
Допуск: готово
Риск: локальный
Договор: сохранён — порядок учёта, флаг UDP, сообщения, ветки исключений и применение снимка остаются прежними.
Исправление и проверка: вынести только учёт уже возвращённого снимка в закрытый метод сеанса. Оставить его в том же `try` между чтением и применением; не объединять с обработкой исключений.

#### EV-001-01
Источник: `../../../src/ConnectMonitor.Core/MonitorSession.cs:681-692`
Подтверждает: снимок получен после сканирования и обработки очереди; ошибка TCP учитывается по отдельному флагу.

                    await ScanProcessesAsync(request, token).ConfigureAwait(false);
                    var tracked = CurrentTrack;
                    DrainEvents();
                    var snapshot = await _sockets.ReadAsync(request.IncludeUdp, token).ConfigureAwait(false);

                    // A snapshot can carry one readable table and one failed table; the failure is
                    // counted for that table only, and its rows from the other table stay usable.
                    if (snapshot.TcpFailed)
                    {
                        _diagnostics.TcpSnapshotFailed(snapshot.Error ?? "TCP table failed");
                    }
                    else

#### EV-001-02
Источник: `../../../src/ConnectMonitor.Core/MonitorSession.cs:693-704`
Подтверждает: читаемый TCP считается успехом; учёт UDP включается только по запросу.

                    {
                        _diagnostics.TcpSnapshotSucceeded();
                    }

                    if (request.IncludeUdp)
                    {
                        if (snapshot.UdpFailed)
                        {
                            _diagnostics.UdpSnapshotFailed(snapshot.Error ?? "UDP table failed");
                        }
                        else
                        {

#### EV-001-03
Источник: `../../../src/ConnectMonitor.Core/MonitorSession.cs:705-711`
Подтверждает: учёт UDP завершается перед журналом; активность берётся из результата применения снимка.

                            _diagnostics.UdpSnapshotSucceeded();
                        }
                    }

                    var result = _journal.ApplySnapshot(tracked, snapshot, NameFor);
                    Interlocked.Exchange(ref _active, result.Active);
                }

#### EV-001-04
Источник: `../../../src/ConnectMonitor.Core/Diagnostics.cs:122-133`
Подтверждает: успешный TCP увеличивает только число прочитанных снимков TCP.

        public void TcpSnapshotSucceeded()
        {
            lock (_sync)
            {
                _tcpSnapshots++;
            }
        }

        public void TcpSnapshotFailed(string message)
        {
            lock (_sync)
            {

#### EV-001-05
Источник: `../../../src/ConnectMonitor.Core/Diagnostics.cs:148-156`
Подтверждает: ошибка UDP увеличивает оба счётчика UDP и сохраняет сообщение.

        public void UdpSnapshotFailed(string message)
        {
            lock (_sync)
            {
                _udpSnapshots++;
                _udpFailures++;
                _lastError = message;
            }
        }

#### EV-001-06
Источник: `../../../tests/ConnectMonitor.Tests/SessionTests.cs:173-181`
Подтверждает: в тесте передан читаемый TCP для PID 42 и ошибка только UDP.

            var row = Row(42, "198.18.5.119", 443, TcpConnectionState.Established);
            var sockets = new FakeSockets(_ => new SocketSnapshot(new[] { row }, Array.Empty<UdpEndpoint>(), "UDP: table read failed")
            {
                TcpFailed = false,
                UdpFailed = true,
            });
            var session = NewSession(journal, new Diagnostics(), sockets);
            session.Start(Request());
            WaitUntil(() => session.Cycles >= 1, "the partial snapshot was applied");

#### EV-001-07
Источник: `../../../tests/ConnectMonitor.Tests/SessionTests.cs:183-191`
Подтверждает: тест различает счётчики, журнал TCP и строку ошибки UDP.

            var snapshot = session.Diagnostics;
            TestAssert.AreEqual(0L, snapshot.TcpFailures, "the TCP table was readable");
            TestAssert.AreEqual(1L, snapshot.UdpFailures, "the UDP table failure is counted for UDP only");
            TestAssert.IsTrue(
                journal.Entries.Any(entry => entry.Text.Contains("198.18.5.119:443", StringComparison.Ordinal)),
                "the readable TCP row is still a line");
            TestAssert.IsTrue(
                journal.Entries.Any(entry => entry.Kind == JournalKind.Error && entry.Text.Contains("UDP: table read failed", StringComparison.Ordinal)),
                "the failed table is an error line");

#### EV-001-08
Источник: `../../../src/ConnectMonitor.Core/Journal.cs:307-318`
Подтверждает: журнал принимает тот же снимок, записывает ошибку перед строками TCP и UDP.

            var added = new List<JournalEntry>();
            lock (_sync)
            {
                if (snapshot.Error != null)
                {
                    added.Add(AddError("socket snapshot", snapshot.Error));
                }

                var active = ApplyConnections(track, snapshot, names, added);
                ApplyUdp(track, snapshot.Udp, added);
                return new SnapshotResult(added, active);
            }

#### SC-001-01
Сценарий: обычный
Вход: первый завершённый цикл с пустым успешным TCP, UDP выключен; оба списка пусты, ошибки нет.
Получатель: счётчики и журнал сеанса.
Способ: разбор
- EV-001-01: источник вызван с выключенным UDP; `TcpFailed` ложен.
- EV-001-02: выполняется успех TCP; тело учёта UDP пропущено.
- EV-001-04: увеличивается только счётчик TCP.
- EV-001-03: неизменённый снимок передаётся журналу.
- EV-001-08: строки ошибки нет, пустые списки не добавляют строк снимка.
Результат: TCP-снимки 1, TCP-ошибки 0, оба счётчика UDP 0; от снимка новых строк нет.
Сохранение: частный метод перемещает только прежние вызовы диагностики; применение снимка остаётся за ним на прежнем месте.

#### SC-001-02
Сценарий: граница
Вход: первый завершённый цикл из `PartialSnapshotFailureCountsOnlyTheFailedTable`; UDP включён, для PID 42 читается TCP к адресу 198.18.5.119:443, UDP вернул ошибку.
Получатель: счётчики и журнал сеанса.
Способ: разбор
- EV-001-06: у одного снимка флаги TCP=false, UDP=true, ошибка `UDP: table read failed`.
- EV-001-02: сначала учтён успех TCP, затем вызвана ошибка UDP с текстом снимка.
- EV-001-05: UDP-снимки и UDP-ошибки увеличены на 1, исходный текст ошибки сохранён.
- EV-001-03: обе части того же снимка переданы журналу.
- EV-001-08: ошибка записана до обработки строк TCP.
- EV-001-07: утверждения на этом входе различают обе части результата.
Результат: TCP-ошибки 0, UDP-ошибки 1; журнал содержит строку ошибки UDP и читаемую строку TCP.
Сохранение: диагностика получает те же поля ровно в том же порядке, журнал получает тот же снимок; частичный результат не становится исключением.

### AUD-002 — Исправить — ARCH-02, TYPE-05
Место: [разбор TCP и UDP](../../../src/ConnectMonitor.Windows/SocketSnapshotSource.cs#L91-L154).
Факт: оба метода проверяют четырёхбайтовый заголовок, читают беззнаковое количество записей и вычисляют требуемый размер через `long`. Правила строк TCP и UDP при этом различны.
Последствие: изменение проверки длины или способа расчёта надо внести дважды; частный метод для заголовка устраняет это, не пряча разные раскладки строк.
Допуск: готово
Риск: подстановка
Договор: сохранён — обе публичные точки входа неизменны; сохраняются длина и порядок байтов заголовка, исходный порядок строк, допустимость хвостовых байтов, тип и текст ошибок.
Исправление и проверка: вынести только проверку заголовка и длины в закрытый метод с явными размером строки и названием протокола. Оставить разбор тел и маршруты ошибок источника на месте.

#### EV-002-01
Источник: `../../../src/ConnectMonitor.Windows/SocketSnapshotSource.cs:97-108`
Подтверждает: TCP проверяет минимальную и расчётную длину, не требуя точного равенства размеру.

        {
            if (table.Length < 4)
            {
                throw new SnapshotSourceException("TCP table is truncated: it has no row count");
            }

            var count = BinaryPrimitives.ReadUInt32LittleEndian(table);
            var required = 4 + (long)count * TcpRowSize;
            if (table.Length < required)
            {
                throw new SnapshotSourceException(
                    "TCP table is truncated: " + count + " rows need " + required + " bytes, got " + table.Length);

#### EV-002-02
Источник: `../../../src/ConnectMonitor.Windows/SocketSnapshotSource.cs:129-140`
Подтверждает: UDP применяет ту же схему, но со своим размером строки и текстом ошибки.

        {
            if (table.Length < 4)
            {
                throw new SnapshotSourceException("UDP table is truncated: it has no row count");
            }

            var count = BinaryPrimitives.ReadUInt32LittleEndian(table);
            var required = 4 + (long)count * UdpRowSize;
            if (table.Length < required)
            {
                throw new SnapshotSourceException(
                    "UDP table is truncated: " + count + " rows need " + required + " bytes, got " + table.Length);

#### EV-002-03
Источник: `../../../src/ConnectMonitor.Windows/SocketSnapshotSource.cs:26-27`
Подтверждает: строка TCP занимает 24 байта, строка UDP — 12 байтов.

        private const int TcpRowSize = 24;
        private const int UdpRowSize = 12;

#### EV-002-04
Источник: `../../../src/ConnectMonitor.Windows/SocketSnapshotSource.cs:111-122`
Подтверждает: проверенный счётчик определяет число строк TCP; раскладка строки не часть общей проверки.

            var rows = new List<TcpConnection>((int)count);
            for (var index = 0; index < count; index++)
            {
                var row = table.Slice(4 + index * TcpRowSize, TcpRowSize);
                var state = MapTcpState(BinaryPrimitives.ReadUInt32LittleEndian(row));
                var localAddress = new IPAddress(row.Slice(4, 4).ToArray());
                var localPort = ReadNetworkPort(BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(8, 4)));
                var remoteAddress = new IPAddress(row.Slice(12, 4).ToArray());
                var remotePort = ReadNetworkPort(BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(16, 4)));
                var pid = unchecked((int)BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(20, 4)));
                rows.Add(new TcpConnection(pid, localAddress, localPort, remoteAddress, remotePort, state));
            }

#### EV-002-05
Источник: `../../../src/ConnectMonitor.Windows/SocketSnapshotSource.cs:143-153`
Подтверждает: UDP разбирает только локальный адрес, порт и PID, в порядке входных строк.

            var rows = new List<UdpEndpoint>((int)count);
            for (var index = 0; index < count; index++)
            {
                var row = table.Slice(4 + index * UdpRowSize, UdpRowSize);
                var localAddress = new IPAddress(row.Slice(0, 4).ToArray());
                var localPort = ReadNetworkPort(BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(4, 4)));
                var pid = unchecked((int)BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(8, 4)));
                rows.Add(new UdpEndpoint(pid, localAddress, localPort));
            }

            return rows;

#### EV-002-06
Источник: `../../../tests/ConnectMonitor.Tests/SnapshotTests.cs:141-152`
Подтверждает: тест для одной TCP-записи фиксирует PID, адреса, порты и состояние.

            var table = TcpTable(TcpRow(5, Loopback, 50374, RemoteAddress, 443, 42));

            var rows = SocketSnapshotSource.ParseTcpTable(table);

            TestAssert.AreEqual(1, rows.Count, "one row is parsed");
            var row = rows[0];
            TestAssert.AreEqual(42, row.Pid, "the owner pid is read");
            TestAssert.AreEqual("127.0.0.1", row.LocalAddress.ToString(), "the local address is read in network order");
            TestAssert.AreEqual(50374, row.LocalPort, "the local port is swapped back from network order");
            TestAssert.AreEqual("198.18.5.119", row.RemoteAddress.ToString(), "the remote address is read in network order");
            TestAssert.AreEqual(443, row.RemotePort, "the remote port is swapped back from network order");
            TestAssert.AreEqual(TcpConnectionState.Established, row.State, "state 5 is established");

#### EV-002-07
Источник: `../../../tests/ConnectMonitor.Tests/SnapshotTests.cs:211-218`
Подтверждает: тест для одной UDP-записи фиксирует PID и локальный адрес с портом.

            var table = UdpTable(Udp(Loopback, 5353, 77));

            var rows = SocketSnapshotSource.ParseUdpTable(table);

            TestAssert.AreEqual(1, rows.Count, "one UDP endpoint is parsed");
            TestAssert.AreEqual(77, rows[0].Pid, "the owner pid is read");
            TestAssert.AreEqual(5353, rows[0].LocalPort, "the local port is swapped back from network order");
            TestAssert.AreEqual("127.0.0.1", rows[0].LocalAddress.ToString(), "the local address is read");

#### SC-002-01
Сценарий: обычный
Вход: TCP из `TcpRowKeepsAddressPortStateAndOwner`: заголовок со счётчиком 1 и полная строка.
Получатель: вызывающий `ParseTcpTable`.
Способ: разбор
- EV-002-03: размер строки 24.
- EV-002-01: из заголовка получается 1, проверка пропускает 28 байтов.
- EV-002-04: цикл добавляет одну запись из тела.
- EV-002-06: тест того же входа фиксирует поля этой записи.
Результат: одна запись TCP: PID 42, 127.0.0.1:50374 → 198.18.5.119:443, Established.
Сохранение: метод заголовка возвращает то же количество, тело TCP остаётся неизменным.

#### SC-002-02
Сценарий: граница
Вход: 27 байтов TCP; заголовок `01 00 00 00`.
Получатель: вызывающий `ParseTcpTable`.
Способ: разбор
- EV-002-03: требуются 24 байта на строку.
- EV-002-01: счётчик 1, нужно 4 + 24 = 28; ошибка возникает до разбора тела.
Результат: SnapshotSourceException: TCP table is truncated: 1 rows need 28 bytes, got 27
Сохранение: проверка использует тот же размер и имя TCP, выбрасывает то же исключение перед циклом.

#### SC-002-03
Сценарий: обычный
Вход: UDP из `UdpTableKeepsLocalEndpointAndOwner`: заголовок со счётчиком 1 и полная строка.
Получатель: вызывающий `ParseUdpTable`.
Способ: разбор
- EV-002-03: размер строки 12.
- EV-002-02: из заголовка получается 1, проверка пропускает 16 байтов.
- EV-002-05: цикл добавляет одну локальную запись.
- EV-002-07: тест того же входа фиксирует эти поля.
Результат: одна запись UDP: PID 77, 127.0.0.1:5353; без удалённого адреса и состояния.
Сохранение: общая проверка не читает ни одного поля строки UDP.

#### SC-002-04
Сценарий: граница
Вход: 15 байтов UDP; заголовок `01 00 00 00`.
Получатель: вызывающий `ParseUdpTable`.
Способ: разбор
- EV-002-03: требуются 12 байтов на строку.
- EV-002-02: счётчик 1, нужно 4 + 12 = 16; ошибка возникает до разбора тела.
Результат: SnapshotSourceException: UDP table is truncated: 1 rows need 16 bytes, got 15
Сохранение: имя UDP и расчёт именно из 12 байтов остаются отдельными параметрами, порядок проверок прежний.

### AUD-003 — Исправить — ARCH-02
Место: [добавление пакета](../../../src/ConnectMonitor.App/MainWindow.cs#L445-L479) и [перестроение текста](../../../src/ConnectMonitor.App/MainWindow.cs#L1026-L1054) журнала окна.
Факт: два метода одинаково собирают текст из `ToDisplayLine()` и `\n`, но один дописывает пакет, другой заменяет текст снимком.
Последствие: при изменении формата пакета два пути легко разойдутся, а замена одного обработчика другим потеряет различие между дописыванием и заменой.
Допуск: готово
Риск: подстановка
Договор: внутренний — одна точка сборки текста; добавление, замена, ограничение длины, прокрутка и получение данных остаются раздельными.
Исправление и проверка: вынести в закрытый метод только построение строки из списка; оставить операции над полем журнала, очередь и экспорт без изменений.

#### EV-003-01
Источник: `../../../src/ConnectMonitor.App/MainWindow.cs:445-451`
Подтверждает: обновление окна добавляет текст только для непустого пакета.

        private void Refresh()
        {
            var lines = _controller.DrainMessages();
            if (lines.Count > 0)
            {
                AppendLines(lines);
            }

#### EV-003-02
Источник: `../../../src/ConnectMonitor.App/MainWindow.cs:468-479`
Подтверждает: пакет дописывается в исходном порядке; затем применяется ограничение и прокрутка.

        private void AppendLines(IReadOnlyList<JournalEntry> lines)
        {
            var builder = new System.Text.StringBuilder();
            foreach (var line in lines)
            {
                builder.Append(line.ToDisplayLine()).Append('\n');
            }

            _journal.AppendText(builder.ToString());
            TrimJournalText();
            _journal.ScrollToEnd();
        }

#### EV-003-03
Источник: `../../../src/ConnectMonitor.App/MainWindow.cs:1030-1040`
Подтверждает: тот же формат используется при замене текста снимком, включая пустой снимок.

            var entries = _controller.TakeJournalSnapshot();
            var builder = new System.Text.StringBuilder();
            foreach (var entry in entries)
            {
                builder.Append(entry.ToDisplayLine()).Append('\n');
            }

            _journal.Text = builder.ToString();
            TrimJournalText();
            _journal.ScrollToEnd();
        }

#### EV-003-04
Источник: `../../../src/ConnectMonitor.Core/Journal.cs:37-40`
Подтверждает: отметку локального времени и пробел перед текстом уже формирует запись журнала.

        public string ToDisplayLine()
        {
            return string.Concat("[", Timestamp.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture), "] ", Text);
        }

#### SC-003-01
Сценарий: обычный
Вход: уже есть текст `old\n`; пришёл пакет `alpha`, `beta` в таком порядке, местное время записей 12:34:56 и 12:35:00; лимит длины не достигнут.
Получатель: операция добавления текста в журнал окна.
Способ: разбор
- EV-003-01: непустой пакет отправлен на добавление.
- EV-003-04: отметки времени добавлены до текста каждой записи.
- EV-003-02: обе строки собраны последовательно с LF после каждой и переданы в `AppendText` без удаления прежнего текста.
Результат: к прежнему тексту добавляется пакет `[12:34:56] alpha\n[12:35:00] beta\n`.
Сохранение: общий метод возвращает такой же пакет, вызов `AppendText` остаётся в ветке добавления.

#### SC-003-02
Сценарий: граница
Вход: уже есть текст `old\n`; очередной пакет пуст.
Получатель: операция добавления текста в журнал окна.
Способ: разбор
- EV-003-01: при количестве 0 вызова `AppendLines` нет.
Результат: прежний текст журналом этого обновления не меняется; нет добавления или прокрутки от пакета.
Сохранение: условие остаётся у обновления окна, общий метод при пустой очереди не вызывается.

#### SC-003-03
Сценарий: обычный
Вход: уже есть текст `old\n`; получен полный снимок с `alpha`, `beta` и тем же местным временем 12:34:56 и 12:35:00; лимит длины не достигнут.
Получатель: присваивание полного текста журналу окна.
Способ: разбор
- EV-003-04: отметки добавляются тем же способом.
- EV-003-03: две строки снимка передаются на замену текста с LF после каждой; старое содержимое не входит в присваиваемое значение.
Результат: присваивается `[12:34:56] alpha\n[12:35:00] beta\n`, без `old`.
Сохранение: вызов получения снимка, присваивание, ограничение и прокрутка остаются в методе перестроения.

#### SC-003-04
Сценарий: граница
Вход: уже есть текст `old\n`; получен полный снимок без строк.
Получатель: присваивание полного текста журналу окна.
Способ: разбор
- EV-003-03: цикл не делает итераций; присваивается пустая строка, затем выполняются ограничение и прокрутка.
Результат: прежний текст заменяется пустой строкой.
Сохранение: общий метод возвращает пустую строку, перестроение не получает ранний выход, который есть у обновления пакетом.

### AUD-004 — Нужно уточнить — API-02, LINK-02
Место: [сканирование окна](../../../src/ConnectMonitor.Core/MonitorController.cs#L231-L281) и [обёртка опроса](../../../src/ConnectMonitor.Core/SnapshotPump.cs#L31-L107).
Факт: у обоих путей есть ожидание с таймаутом и отсечка параллельных сканирований, но контроллер передаёт свою отсечку фоновому сеансу, а обёртка заводит собственную. Отличаются и возвраты при отмене задачи источника.
Последствие: прямая подстановка только в окно разорвёт общую отсечку; даже с общей отсечкой нельзя автоматически перенести тексты и различия исходов.
Допуск: сверка
Ограничение: надо подтвердить один и тот же экземпляр отсечки у окна и фона и таблицу исходов для занятости, отмены и позднего завершения. Пока не подменять реализацию, не удалять публичный класс и не считать отсутствие вызовов вне тестов доказательством отсутствия внешних потребителей.

#### EV-004-01
Источник: `../../../src/ConnectMonitor.Core/MonitorController.cs:336`
Подтверждает: контроллер отдаёт сеансу ту же отсечку, которую использует для собственного сканирования.

            var session = new MonitorSession(Journal, _diagnostics, _processes, _sockets, _clock, processGate: _scanGate);

#### EV-004-02
Источник: `../../../src/ConnectMonitor.Core/MonitorSession.cs:108-111`
Подтверждает: сеанс хранит переданный экземпляр, а отдельный создаёт только при его отсутствии.

            _clock = clock ?? (() => DateTimeOffset.UtcNow);
            _queueCapacity = Math.Max(1, queueCapacity);
            _processGate = processGate ?? new PollGate();
        }

#### EV-004-03
Источник: `../../../src/ConnectMonitor.Core/SnapshotPump.cs:39-44`
Подтверждает: обёртка имеет свою закрытую отсечку, передача общей через вызов не предусмотрена.

    public sealed class SnapshotPump<T>
        where T : class
    {
        private readonly PollGate _gate = new();

        public async Task<PollResult<T>> PollAsync(Func<Task<T>> read, TimeSpan timeout, CancellationToken cancellationToken = default)

#### EV-004-04
Источник: `../../../src/ConnectMonitor.Core/MonitorController.cs:264-269`
Подтверждает: если первой завершилась задача чтения отменой, контроллер возвращает отказ с сообщением об отмене.

                return new ProcessScanResult(true, null, await read.ConfigureAwait(false));
            }
            catch (OperationCanceledException)
            {
                return new ProcessScanResult(false, "the process scan was cancelled", Array.Empty<ProcessRow>());
            }

#### EV-004-05
Источник: `../../../src/ConnectMonitor.Core/SnapshotPump.cs:92-99`
Подтверждает: обёртка для такой отмены возвращает `TimedOut` со своим сообщением.

            try
            {
                return new PollResult<T>(PollOutcome.Completed, await work.ConfigureAwait(false), null, null);
            }
            catch (OperationCanceledException)
            {
                return new PollResult<T>(PollOutcome.TimedOut, null, "the poll was cancelled", null);
            }
