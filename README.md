# FreeIPA Account Exporter 1.0.1

Go-экспортёр для Prometheus, Helm chart и русскоязычный Grafana dashboard. Только LDAP Bind и Search; административные права не нужны для атрибутов, доступных вашей системной УЗ. Пароль не выводится в метрики.

## Сборка

```bash
go mod tidy
go test ./...
docker build -t registry.example.ru/freeipa-account-exporter:1.0.1 .
docker push registry.example.ru/freeipa-account-exporter:1.0.1
```

В закрытом контуре используйте `--build-arg GOPROXY=https://your-go-proxy/` и внутренние зеркала базовых образов в Dockerfile. Go-зависимости должны быть доступны. Chart рассчитан на Helm 3.

## Установка

```bash
kubectl create namespace monitoring
kubectl -n monitoring create secret generic freeipa-account-exporter-credentials \
  --from-literal=LDAP_BIND_USER='uid=binddn_kkd,cn=sysaccounts,cn=etc,dc=domain,dc=corp' \
  --from-file=LDAP_BIND_PASSWORD=/secure/path/password.txt
```

Файл пароля должен содержать только пароль без завершающего перевода строки. Если используется корпоративный CA:

```bash
kubectl -n monitoring create configmap freeipa-ca --from-file=ca.crt=/path/to/ipa-ca.crt
helm upgrade --install freeipa-account-exporter ./chart/freeipa-account-exporter -n monitoring \
  --set image.repository=registry.example.ru/freeipa-account-exporter \
  --set ldap.caConfigMap=freeipa-ca \
  --set-file accounts=accounts.txt
```

Если CA уже доверенный, уберите параметр `ldap.caConfigMap`. TLS проверяется; при IP укажите `ldap.tlsServerName` с DNS-именем сертификата. В `values.yaml` задан ваш LDAP-сервер и Base DN. Пароль и полный Bind DN берутся из существующего Secret. Chart содержит только Deployment, ConfigMap со списком УЗ и Service. Настройте scrape Service на `/metrics` в Prometheus самостоятельно.

## Список УЗ

`accounts.txt`: одна УЗ на строку, пустые строки и комментарии `#` игнорируются. Повторный Helm upgrade с `--set-file accounts=accounts.txt` обновляет ConfigMap, kubelet обновляет файл, экспортёр перечитывает его при следующем опросе. Перезапуск не нужен. ConfigMap ограничен 1 МиБ. Пакетный поиск по 100 УЗ по умолчанию. Изменение ENV через Helm перезапускает Pod, изменение Secret/CA требует ручного перезапуска. Интервал — пауза между завершением и началом циклов.

## Grafana

Ручной импорт: Dashboards → New → Import → загрузите `monitoring/dashboard-grafana.json` → выберите Prometheus. Фильтры по экземпляру и УЗ. Дашборд содержит статус опроса, Bind DN, сервер, блокировки, сроки, даты, возраст паролей и УЗ, видимые группы, почту и графики. Даты переведены из Unix секунд в миллисекунды для Grafana. У каждой метрики своя таблица, чтобы отсутствие данных не превращалось в ноль и несколько адресов не дублировали числовые показатели.


## Проверка

```bash
helm lint ./chart/freeipa-account-exporter
helm template freeipa-account-exporter ./chart/freeipa-account-exporter -n monitoring
kubectl -n monitoring port-forward svc/freeipa-account-exporter 8080:8080
curl -s http://localhost:8080/metrics
```

Новая метрика:

```text
freeipa_exporter_info{bind_user="uid=binddn,cn=sysaccounts,cn=etc,dc=domain,dc=corp",bind_dn="uid=binddn,cn=sysaccounts,cn=etc,dc=domain,dc=corp",ldap_host="ldaps.domain.corp"} 1
```

`bind_user` — настроенный логин/DN; `bind_dn` — DN, с которым успешно выполнен bind в последнем цикле (пустой при ошибке или до первого опроса). `freeipa_up` подтверждает успешность. Это LDAP-УЗ, а не Kubernetes ServiceAccount. Контейнер работает под UID 65532, токен Kubernetes не монтируется. Для отсутствующих дат и недоступных атрибутов числовые метрики не публикуются. Временная Kerberos-блокировка не проверяется (`temporary_lock_known=0`); `locked` означает только административную блокировку. Поиск ограничен активными пользователями `cn=users,cn=accounts`, не системными УЗ или Kerberos services. `exists=0` означает не найдено в видимой области. Число групп включает только видимые DN групп (не HBAC/SUDO). Если memberOf отсутствует, число групп неизвестно. Email — отдельная метрика, несколько адресов дают несколько строк. Метрики не содержат пароля, но содержат логины, DN и почту: ограничьте доступ к Service, Prometheus и Grafana. Liveness проверяет процесс, не LDAP. Ошибки пакетных запросов не публикуют старые значения как актуальные.

## Статус проверки

Go-код отформатирован gofmt. В среде подготовки отсутствуют загруженные зависимости Go и Helm, поэтому компиляция, unit-тесты, helm lint и реальный импорт Grafana не подтверждены. JSON проверен синтаксически. Проверить в целевом контуре до PROD.

## Изменения 1.0.1

`LDAP_ASSUME_UNLOCKED_IF_MISSING` (по умолчанию `false`) / `ldap.assumeUnlockedIfMissing` в Helm: при `true` отсутствующий nsAccountLock трактуется как отсутствие административного отключения. Включать только после подтверждения ACL на отключённых технических УЗ. Явный TRUE всегда означает отключение; некорректное значение остаётся неизвестным. Временная блокировка не проверяется.

В Service добавлены ранее согласованные аннотации discovery vmagent. В архиве последняя версия компактного дашборда v4; импорт отдельно.

## Helm Chart 1.0.2 (образ приложения остаётся v1.0.1)

CA можно задать прямо в values.yaml, в формате PEM (включая несколько сертификатов):

```yaml
ldap:
  caConfigMap: ""
  caCertificate: |
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
```

Или передать файл: `helm upgrade freeipa-account-exporter ./chart/freeipa-account-exporter -n monitoring --reuse-values --set ldap.caConfigMap= --set-file ldap.caCertificate=./ca.crt`.
Chart создаёт ConfigMap `<release>-ca`, монтирует `/certs/ca.crt` и передаёт `LDAP_CA_FILE`. Изменение PEM меняет checksum шаблона Pod и запускает rollout. Внешний ConfigMap по-прежнему поддерживается; при его обновлении нужен ручной restart. Одновременная настройка обоих вариантов запрещена. Если оба пусты, используется системное хранилище CA. Не помещайте приватные ключи в values.yaml.
