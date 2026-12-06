# Проверка хранилищ из PowerShell

Запускать в новом окне PowerShell из HumoHunt, с доступными Docker Engine, Compose v2 и uv. Использовать свободные порты 8123, 7474, 7687, 5432, 4318 и 8000. При занятых портах выбрать другой стенд. Значения HUMOHUNT_* в родительской среде переопределяют dotenv, поэтому процедура требует чистого сеанса.

Compose использует ClickHouse 24.8, Neo4j 5.26 Community, PostgreSQL 16 Alpine, OTel Collector и локальный образ API. Точные digest закреплены в docker-compose.yml. Проверка test_every_store_answers обращается к трём реальным драйверам. test_ready_endpoint_against_stack вызывает приложение через TestClient с теми же хранилищами.

```powershell
$root = (Resolve-Path .).Path
if (Get-ChildItem Env:HUMOHUNT_*) { throw 'Use a clean test session' }
$id = 'hunt-smoke-' + [guid]::NewGuid().ToString('N')
$dir = New-Item -ItemType Directory -Path (Join-Path $root ".pytest_cache/$id") -Force
Copy-Item .env.example $dir.FullName
uv run --frozen python -c "import sys; from pathlib import Path; sys.path.insert(0,'scripts'); import gen_env; sys.exit(gen_env.main([],root=Path(sys.argv[1])))" $dir.FullName
if ($LASTEXITCODE) { throw 'Secret generation failed' }
$env:HUMOHUNT_ENV_FILE = Join-Path $dir.FullName '.env'
$dc = @('compose','-p',$id,'--env-file',$env:HUMOHUNT_ENV_FILE,'-f',(Join-Path $root 'docker-compose.yml'))
docker @dc config --quiet
if ($LASTEXITCODE) { throw 'Invalid compose configuration' }
try {
    docker @dc up -d --wait --wait-timeout 420 clickhouse neo4j postgres
    if ($LASTEXITCODE) { throw 'Compose startup failed' }
    Push-Location $dir.FullName
    try {
        $env:HUMOHUNT_RUN_INTEGRATION = '1'
        uv run --project $root --frozen python -m pytest -q -m integration (Join-Path $root 'tests/integration/test_storage_smoke.py')
        if ($LASTEXITCODE) { throw 'Storage integration failed' }
    } finally { Pop-Location }
} finally {
    docker @dc down
    Remove-Item Env:HUMOHUNT_RUN_INTEGRATION -ErrorAction SilentlyContinue
    Remove-Item Env:HUMOHUNT_ENV_FILE -ErrorAction SilentlyContinue
}
```

gen_env создаёт HUMOHUNT_SECRET_KEY и независимые пароли HUMOHUNT_CLICKHOUSE__PASSWORD, HUMOHUNT_NEO4J__PASSWORD, HUMOHUNT_POSTGRES__PASSWORD. Имена пользователей и БД берутся из .env.example. Каждый запуск получает отдельное имя Compose и новые тома. down сохраняет тома. В текущей среде команда Docker отсутствует, перечисление WSL-дистрибутивов завершается Wsl/EnumerateDistros/Service/E_ACCESSDENIED. Процедура подготовлена для стенда, её реальный запуск остаётся открытым.

A standalone investigation adapter can use the existing read-only Hunting Query v1 readers with a trusted resolver and caller-owned source lifetimes. Keep each evidence spool and graph binding under its own authorized tenant and source consistency boundary. [Investigation execution contract](INVESTIGATION_EXECUTION_CONTRACT.md)
