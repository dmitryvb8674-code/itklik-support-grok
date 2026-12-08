<?php
// 1.7.18 «Диалог»: тонкая точка приёма webhook MAX.
// Только проверка, долговечная запись во входящую очередь и ответ. Внешние вызовы — после ответа.
// Публичный webhook не является общим API: никаких сессий, cookie и действий от имени пользователя.
require_once __DIR__.'/rc65_guard.php';
function mxb_wh_reply(int $code, string $msg): void {
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8'); header('Cache-Control: no-store'); header('X-Content-Type-Options: nosniff'); header('Referrer-Policy: no-referrer');
    echo json_encode(['ok' => $code === 200, 'status' => $msg]);
}
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') { header('Allow: POST'); mxb_wh_reply(405, 'method'); exit; }
// Общий замок обновлений: при обслуживании rc65_enter отвечает 503 до записи события.
rc65_enter(__DIR__);
require __DIR__.'/inc.php';
require_once __DIR__.'/max_bot.php';
$started = microtime(true);
try {
    if (!mxb_ready() || mxb_mode() === 'off' || mxb_bot_id() === '') { mxb_wh_reply(403, 'disabled'); exit; }
    $secret = mxb_secret(); $given = $_SERVER['HTTP_X_MAX_BOT_API_SECRET'] ?? '';
    if ($secret === '' || !is_string($given) || !hash_equals($secret, $given)) { mxb_wh_reply(403, 'secret'); exit; }
    $ct = strtolower(trim(explode(';', (string)($_SERVER['CONTENT_TYPE'] ?? ''))[0]));
    if ($ct !== 'application/json') { mxb_wh_reply(415, 'content_type'); exit; }
    $len = $_SERVER['CONTENT_LENGTH'] ?? null;
    if ($len !== null && (!ctype_digit((string)$len) || (int)$len > MXB_MAX_BODY)) { mxb_wh_reply(413, 'size'); exit; }
    $raw = file_get_contents('php://input', false, null, 0, MXB_MAX_BODY + 1);
    if (!is_string($raw) || strlen($raw) > MXB_MAX_BODY) { mxb_wh_reply(413, 'size'); exit; }
    $u = json_decode($raw, true, 32, JSON_BIGINT_AS_STRING);
    if (!is_array($u) || array_is_list($u)) { mxb_wh_reply(400, 'json'); exit; }
    try { $ev = mxb_parse_update($u, mxb_bot_id()); }
    catch (InvalidArgumentException $e) { mxb_wh_reply(400, 'schema'); exit; }
    unset($raw, $u);
    if ($ev === null) { mxb_wh_reply(200, 'ignored'); exit; }
    try { $r = mxb_inbox_store($ev); }
    catch (Throwable $e) { error_log('ITK MXB webhook store failed: '.get_class($e)); mxb_wh_reply(503, 'storage'); exit; }
} catch (Throwable $e) {
    error_log('ITK MXB webhook failed: '.get_class($e)); mxb_wh_reply(503, 'unavailable'); exit;
}
mxb_wh_reply(200, $r['duplicate'] ? 'duplicate' : 'accepted');
// Быстрый путь: ответ отправлен, обработка в том же процессе после закрытия соединения (PHP-FPM).
// При недоступности — обработает cron. Блокировка worker'а общая, параллельных обработчиков нет.
if (!$r['duplicate'] && function_exists('fastcgi_finish_request') && mxb_setting('mxb_fast', '1') === '1') {
    fastcgi_finish_request();
    ignore_user_abort(true);
    try { mxb_worker(8.0, 10, 15); } catch (Throwable $e) { error_log('ITK MXB fast path: '.get_class($e)); }
}
