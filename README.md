# AI Code Review Backend

Go backend проекта AI Code Review Assistant. Реализованы вход по email/password с Argon2id, сессии PostgreSQL и проверка пользовательской сессии по JWT. API анализа кода и интеграция с LLM пока не реализованы.

## Локальный запуск

Нужны Go 1.27.4, Task, golangci-lint 2.15.0, Docker с Compose и Goose CLI для ручного применения миграций. Docker также нужен для интеграционных тестов Testcontainers.

```bash
cp .env.example .env
# Замените учебные значения POSTGRES_PASSWORD и JWT_SECRET в .env.
docker compose --env-file .env up -d postgres
# Экспортируйте DATABASE_URL из .env в окружение, затем:
goose -dir migrations postgres "$DATABASE_URL" up
task run
```

В PowerShell вместо `cp` можно использовать `Copy-Item .env.example .env`, а переменные загрузить в текущую сессию PowerShell. `task run` читает `.env` через Taskfile. PostgreSQL слушает только `127.0.0.1` на `POSTGRES_PORT`. `DATABASE_URL` должен содержать те же имя пользователя, пароль, базу и порт, что `POSTGRES_*`. `.env.example` содержит только шаблонные значения; `.env` игнорируется Git.

`JWT_SECRET`, `SERVER_PORT` и `DATABASE_URL` обязательны для запуска. Приложение подключается к PostgreSQL, но не применяет миграции автоматически.

`ACCESS_TOKEN_TTL` и `REFRESH_TOKEN_TTL` принимают Go-duration (по умолчанию `15m` и `720h`). `COOKIE_SECURE=false` оставляет cookies доступными для локального HTTP; в production за HTTPS следует установить `COOKIE_SECURE=true`.

## API

`GET /api/auth/session` читает JWT из cookie `access_token`. JWT должен иметь подпись HS256, срок действия, `sub` (ID пользователя) и `sid` (ID сессии). Сессия должна принадлежать пользователю, не быть отозвана и не истечь.

`POST /api/auth/login` принимает `{ "email": "...", "password": "..." }`. Email ищется без учёта регистра. При успехе создаются session и хеш refresh-токена в одной транзакции, а в HttpOnly cookies устанавливаются `access_token` и `refresh_token`; ответ — `200` без тела. Cookie `access_token` использует `Path=/api`, `refresh_token` — `Path=/api/auth/refresh`, `SameSite=Lax`, а `Secure` определяется `COOKIE_SECURE`.

Ошибки login имеют JSON-формат `{ "code": "...", "userError": "..." }`: `400 INVALID_REQUEST`, `401 INVALID_CREDENTIALS`, `403 EMAIL_NOT_VERIFIED`. Технические подробности клиенту не возвращаются.

| Статус | Условие |
| --- | --- |
| `200 OK` | Токен и сессия действительны; JSON содержит `{ "userId": "<UUID>" }` |
| `401 Unauthorized` | Cookie отсутствует или пустая, токен недействителен либо сессия неактивна |
| `500 Internal Server Error` | Ошибка проверки токена или запроса к хранилищу |

При успешной проверке ответ содержит `application/json` с `userId`, взятым из проверенных JWT claims. `POST /api/auth/refresh` получает refresh-токен из HttpOnly cookie и атомарно ротирует его: старый токен помечается использованным, access JWT выпускается до фиксации транзакции, новый refresh устанавливается вместе с новым access-токеном. Повторное использование старого токена атомарно отзывает связанную сессию и возвращает `REFRESH_TOKEN_INVALID`.

Ошибки login, session и refresh имеют единый формат `{ "code": "...", "userError": "..." }`. Используются стабильные коды `INVALID_CREDENTIALS`, `ACCESS_TOKEN_MISSING`, `ACCESS_TOKEN_EXPIRED`, `ACCESS_TOKEN_INVALID`, `REFRESH_TOKEN_MISSING`, `REFRESH_TOKEN_EXPIRED`, `REFRESH_TOKEN_INVALID`, `SESSION_REVOKED`, `SESSION_EXPIRED`, `EMAIL_NOT_VERIFIED` и `INTERNAL_ERROR`. Технические подробности внутренних ошибок клиенту не возвращаются.

## Архитектура

Бизнес-логика `internal/auth` определяет порты `TokenVerifier` и `SessionRepository`. JWT и PostgreSQL адаптеры реализуют эти порты. HTTP-адаптер переводит запрос в вызов сервиса. `cmd/server` — Composition Root: загружает конфигурацию, создаёт подключения, адаптеры и сервис, связывает их и запускает HTTP-сервер. `internal/review` и Ollama-адаптер зарезервированы архитектурными правилами, но в текущей ветке не реализованы.

```mermaid
flowchart LR
  Client --> HTTP[HTTP adapter]
  HTTP --> Auth[auth service and ports]
  JWT[JWT adapter] --> Auth
  PG[PostgreSQL adapter] --> Auth
  Root[cmd/server] --> HTTP
  Root --> JWT
  Root --> PG
  Root --> Auth
  Root --> Config[config]
```

Подробные правила и структура — в [docs/architecture.md](docs/architecture.md).

## Разработка и тесты

| Команда | Назначение |
| --- | --- |
| `task format` | Форматирование Go |
| `task check` | Зависимости, линтер, сборка и все тесты |
| `task test:architecture` | Проверка путей и импортов depguard |
| `task run` | Запуск сервера с `.env` |
| `task hooks:install` | Локальный pre-commit hook с `task check` |

Интеграционные тесты запускают временный PostgreSQL через Testcontainers, применяют миграции Goose и очищают контейнер после теста. Для `task check` требуется работающий Docker daemon.
