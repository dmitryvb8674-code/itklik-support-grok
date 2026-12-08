<?php
// 1.7.18 «Диалог»: двусторонний бот MAX для клиентов.
// Ядро: настройки, транспорт, хранилище, привязка, очереди, worker, уведомления.
// Подключается только из api.php, cron.php и max_webhook.php (после rc65_enter и inc.php).
if (realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) { http_response_code(404); exit; }
require_once __DIR__.'/max_notify.php';
require_once __DIR__.'/max_dialog.php';

const MXB_VERSION = '1.7.18';
const MXB_MAX_BODY = 262144;          // 256 КиБ на событие webhook
const MXB_TEXT_LIMIT = 3500;          // проектный предел одного сообщения в MAX
const MXB_REPLY_LIMIT = 10000;        // действующий предел сообщения в заявке
const MXB_PAIR_TTL = 300;             // 5 минут на всю операцию привязки
const MXB_DIALOG_TTL = 900;           // 15 минут на шаг диалога
const MXB_DRAFT_TTL = 1800;           // черновик не более 30 минут
const MXB_ACTION_TTL = 1800;          // кнопки меню
const MXB_NOTIFY_ACTION_TTL = 259200; // кнопка «Ответить» в уведомлении — 3 суток
const MXB_CODE_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ'; // 32 символа без 0/1/I/O
const MXB_MAX_TRIES = 5;
const MXB_PREFS_DEFAULT = ['reply' => 1, 'wait' => 1, 'status' => 1, 'solved' => 1, 'subj' => 0];
const MXB_EVENTS = ['message_created', 'message_callback', 'bot_started', 'bot_stopped', 'dialog_removed'];

class MxbRetry extends RuntimeException {}
class MxbDenied extends RuntimeException {}

/* ---------- Настройки ---------- */

function mxb_setting(string $k, string $d = ''): string { $r = one('SELECT v FROM settings WHERE k=?', [$k]); return $r ? (string)$r['v'] : $d; }
function mxb_mode(): string { $m = mxb_setting('mxb_mode', 'off'); return in_array($m, ['off', 'pilot', 'clients'], true) ? $m : 'off'; }
function mxb_bot_id(): string { $v = mxb_setting('mxb_bot_id'); return mxb_user_id($v) ?? ''; }
function mxb_bot_name(): string { $v = mxb_setting('mxb_bot_name'); return preg_match('/^[A-Za-z0-9_.-]{2,64}$/D', $v) ? $v : ''; }
/* Токен диалога: свой (mxb_token) или, если свой не задан, токен действующего бота
   уведомлений сотрудникам (mx64_token). API и CA у обоих транспортов общие. */
function mxb_own_token(): string { $v = mxb_setting('mxb_token'); return $v === '' ? '' : dec($v); }
function mxb_staff_token(): string {
    if (!function_exists('mx64_token')) return '';
    try { $t = (string)mx64_token(); } catch (Throwable $e) { return ''; }
    return preg_match('/^[A-Za-z0-9._~+\/=\-]{20,512}$/D', $t) ? $t : '';
}
function mxb_token_src(): string { return mxb_own_token() !== '' ? 'own' : (mxb_staff_token() !== '' ? 'staff' : ''); }
function mxb_token(): string { $t = mxb_own_token(); return $t !== '' ? $t : mxb_staff_token(); }
function mxb_secret(): string { $v = mxb_setting('mxb_secret'); $s = $v === '' ? '' : dec($v); return preg_match('/^[a-f0-9]{64}$/D', $s) ? $s : ''; }
function mxb_pilot(): array { $j = json_decode(mxb_setting('mxb_pilot', '[]'), true); return is_array($j) ? array_values(array_filter(array_map('intval', $j), fn($x) => $x > 0)) : []; }
function mxb_allow_subj(): bool { return mxb_setting('mxb_allow_subj', '0') === '1'; }
function mxb_ready(): bool {
    static $ok = null;
    if ($ok === null) {
        try { $ok = (int)one("SELECT COUNT(*) n FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('mxb_links','mxb_pairings','mxb_dialogs','mxb_actions','mxb_inbox','mxb_outbox','mxb_ops','mxb_rate','mxb_log','msg_src')")['n'] === 10; }
        catch (Throwable $e) { $ok = false; }
    }
    return $ok;
}
function mxb_enabled(): bool { return mxb_ready() && mxb_mode() !== 'off' && mxb_bot_id() !== ''; }
function mxb_migrate(): void {
    $sql = file_get_contents(__DIR__.'/max_bot_schema.sql');
    if (!is_string($sql)) throw new RuntimeException('max_bot_schema.sql недоступен');
    foreach (array_filter(array_map('trim', explode(';', $sql))) as $s) {
        if (!preg_match('/^CREATE TABLE IF NOT EXISTS [a-z0-9_]+ \(/', $s)) throw new RuntimeException('Недопустимая инструкция схемы');
        db()->exec($s);
    }
}

/* ---------- Ключи, идентификаторы, маскирование ---------- */

function mxb_key(string $purpose): string { global $C; return hash_hkdf('sha256', (string)$C['secret'], 32, 'itk-mxb-1718-'.$purpose); }
function mxb_hmac(string $purpose, string $v): string { return hash_hmac('sha256', $v, mxb_key($purpose)); }
/**
 * Аутентифицированное шифрование данных очередей и черновиков (AES-256-GCM).
 * Ключ выводится HKDF из secret; $ctx связывает шифротекст с назначением
 * (подмена значения между колонками или таблицами не проходит проверку).
 * Старые значения без префикса g1: читаются штатным dec() для совместимости.
 */
function mxb_seal(string $ctx, string $plain): string {
    $iv = random_bytes(12); $tag = '';
    $ct = openssl_encrypt($plain, 'aes-256-gcm', mxb_key('seal'), OPENSSL_RAW_DATA, $iv, $tag, 'itk-mxb|'.$ctx, 16);
    if ($ct === false || strlen($tag) !== 16) throw new RuntimeException('Шифрование недоступно');
    return 'g1:'.base64_encode($iv.$tag.$ct);
}
function mxb_open(string $ctx, string $v): ?string {
    if (strncmp($v, 'g1:', 3) !== 0) { $d = dec($v); return $d === '' && $v !== '' ? null : $d; }
    $b = base64_decode(substr($v, 3), true);
    if ($b === false || strlen($b) < 28) return null;
    $pt = openssl_decrypt(substr($b, 28), 'aes-256-gcm', mxb_key('seal'), OPENSSL_RAW_DATA, substr($b, 0, 12), substr($b, 12, 16), 'itk-mxb|'.$ctx);
    return $pt === false ? null : $pt;
}
function mxb_b64(string $raw): string { return rtrim(strtr(base64_encode($raw), '+/', '-_'), '='); }
function mxb_cid(): string { return bin2hex(random_bytes(8)); }
/** Положительный int64 MAX user_id как десятичная строка; без потери точности. */
function mxb_user_id($v): ?string {
    if (is_int($v)) $v = (string)$v;
    if (!is_string($v) || !preg_match('/^[1-9][0-9]{0,18}$/D', $v)) return null;
    if (strlen($v) === 19 && strcmp($v, '9223372036854775807') > 0) return null;
    return $v;
}
/** chat_id может быть отрицательным; храним проверенную десятичную строку. */
function mxb_chat_id($v): ?string {
    if (is_int($v)) $v = (string)$v;
    if (!is_string($v) || !preg_match('/^-?[1-9][0-9]{0,18}$/D', $v)) return null;
    $abs = ltrim($v, '-');
    if (strlen($abs) === 19 && strcmp($abs, $v[0] === '-' ? '9223372036854775808' : '9223372036854775807') > 0) return null;
    return $v;
}
function mxb_mask(string $id): string { return strlen($id) <= 4 ? '••••' : '•••'.substr($id, -4); }
function mxb_name($user): string {
    if (!is_array($user)) return '';
    $n = trim((string)($user['first_name'] ?? $user['name'] ?? ''));
    $n = preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $n) ?? '';
    return mb_substr($n, 0, 40);
}
function mxb_epoch(array $u): string {
    return hash('sha256', implode('|', [(int)$u['id'], (int)($u['sv'] ?? 0), (string)($u['role'] ?? ''), (string)($u['status'] ?? ''), (int)($u['oid'] ?? 0), (int)($u['shared'] ?? 0), (int)($u['force_pw'] ?? 0)]));
}
/** MVP: только активный клиент; в режиме пилота — только из списка. */
function mxb_actor_ok(?array $u): bool {
    if (!$u || ($u['status'] ?? '') !== 'on' || ($u['role'] ?? '') !== 'c' || !empty($u['force_pw']) || (isset($u['verified']) && !(int)$u['verified'])) return false;
    if (mxb_mode() === 'pilot') return in_array((int)$u['id'], mxb_pilot(), true);
    return mxb_mode() === 'clients';
}
function mxb_code_format(string $code): string { return substr($code, 0, 5).'-'.substr($code, 5); }
function mxb_code_normalize(string $in): ?string {
    $c = strtoupper(preg_replace('/[\s-]+/', '', $in) ?? '');
    return strlen($c) === 10 && strspn($c, MXB_CODE_ALPHABET) === 10 ? $c : null;
}
function mxb_code_new(): string { $o = ''; for ($i = 0; $i < 10; $i++) $o .= MXB_CODE_ALPHABET[random_int(0, 31)]; return $o; }

/* ---------- Журнал, лимиты ---------- */

function mxb_log(string $kind, string $outcome, ?int $uid = null, ?int $tid = null, string $detail = '', string $cid = ''): void {
    try { q('INSERT INTO mxb_log(t,cid,kind,outcome,uid,tid,detail) VALUES(?,?,?,?,?,?,?)', [time(), $cid, mb_substr($kind, 0, 24), mb_substr($outcome, 0, 24), $uid, $tid, mb_substr($detail, 0, 160)]); } catch (Throwable $e) { error_log('ITK MXB log failed'); }
}
/** Скользящее окно; ключ хешируется, исходные значения (IP, ID) не хранятся. */
function mxb_rate(string $key, int $limit, int $window): bool {
    global $C;
    $k = substr(hash('sha256', $key), 0, 40); $now = time();
    /* Проверка и запись под именованной блокировкой: параллельные запросы
       с одним ключом не превышают лимит. При недоступной блокировке — отказ. */
    $lock = 'itk_mxr_'.substr(hash('sha256', (string)($C['db_name'] ?? '').'|'.$k), 0, 40);
    $got = one('SELECT GET_LOCK(?,2) ok', [$lock])['ok'] ?? null;
    if ($got !== 1 && $got !== '1') return false;
    try {
        if ((int)one('SELECT COUNT(*) n FROM mxb_rate WHERE k=? AND t>?', [$k, $now - $window])['n'] >= $limit) return false;
        q('INSERT INTO mxb_rate(k,t) VALUES(?,?)', [$k, $now]);
        return true;
    } finally { q('SELECT RELEASE_LOCK(?)', [$lock]); }
}

/* ---------- Транзакции ---------- */

function mxb_tx(callable $fn) {
    global $EVQ;
    $pdo = db();
    if ($pdo->inTransaction()) return $fn();
    $old = $EVQ; $pdo->beginTransaction();
    try { $r = $fn(); ev_flush(); $pdo->commit(); return $r; }
    catch (Throwable $e) { if ($pdo->inTransaction()) $pdo->rollBack(); $EVQ = $old; throw $e; }
}

/* ---------- Транспорт MAX ---------- */

function mxb_http(string $method, string $path, ?array $body = null, ?string $token = null): array {
    if (isset($GLOBALS['mxb_transport']) && is_callable($GLOBALS['mxb_transport'])) return ($GLOBALS['mxb_transport'])($method, $path, $body);
    $token = $token ?? mxb_token();
    if (!preg_match('/^[A-Za-z0-9._~+\/=\-]{20,512}$/D', $token)) throw new RuntimeException('Токен бота MAX не настроен');
    if (!in_array($method, ['GET', 'POST', 'DELETE'], true) || !preg_match('#^/[a-z/]+(\?[A-Za-z0-9_=&%.\-]*)?$#D', $path)) throw new RuntimeException('Недопустимый запрос MAX');
    if (!function_exists('curl_init')) throw new RuntimeException('PHP cURL недоступен');
    $ca = mx64_ca(); $h = curl_init(MX64_URL.$path); $hdrs = [];
    $o = [CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false, CURLOPT_CONNECTTIMEOUT => 3, CURLOPT_TIMEOUT => 6, CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2, CURLOPT_CAINFO => $ca, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_HTTPHEADER => ['Authorization: '.$token, 'Content-Type: application/json'],
        CURLOPT_HEADERFUNCTION => function ($c, $line) use (&$hdrs) { if (stripos($line, 'Retry-After:') === 0) $hdrs['retry'] = (int)trim(substr($line, 12)); return strlen($line); }];
    if ($body !== null) $o[CURLOPT_POSTFIELDS] = json_encode($body, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    try { curl_setopt_array($h, $o); $r = curl_exec($h); $code = (int)curl_getinfo($h, CURLINFO_HTTP_CODE); $err = curl_errno($h); } finally { curl_close($h); }
    $j = is_string($r) ? json_decode($r, true, 32, JSON_BIGINT_AS_STRING) : null;
    return ['http' => $code, 'errno' => $err, 'data' => is_array($j) ? $j : [], 'retry' => max(0, min(3600, (int)($hdrs['retry'] ?? 0)))];
}
/** Решение по исходу отправки. Неопределённый исход неидемпотентного POST не повторяется. */
function mxb_decision(array $r, string $kind, int $tries): array {
    $http = (int)($r['http'] ?? 0); $data = is_array($r['data'] ?? null) ? $r['data'] : []; $errno = (int)($r['errno'] ?? 0);
    if ($errno !== 0 || $http === 0) {
        // Нет соединения (DNS/connect) — запрос не ушёл, повтор безопасен.
        if (in_array($errno, [6, 7], true)) return ['status' => $tries < MXB_MAX_TRIES ? 'retry' : 'failed', 'reason' => 'connect'];
        return ['status' => 'unknown', 'reason' => 'transport_uncertain'];
    }
    if ($http >= 200 && $http < 300) {
        if (($data['success'] ?? null) === false) return ['status' => 'failed', 'reason' => 'api_rejected'];
        if ($kind === 'answer') return ($data['success'] ?? null) === true ? ['status' => 'sent', 'reason' => 'accepted'] : ['status' => 'unknown', 'reason' => 'response_uncertain'];
        $mid = $data['message']['body']['mid'] ?? null;
        if (is_string($mid) && $mid !== '' && strlen($mid) <= 160) return ['status' => 'sent', 'reason' => 'accepted', 'mid' => $mid];
        return ['status' => 'unknown', 'reason' => 'response_uncertain'];
    }
    if ($http === 429) return ['status' => $tries < MXB_MAX_TRIES ? 'retry' : 'failed', 'reason' => 'rate_limit', 'after' => (int)($r['retry'] ?? 0)];
    if ($http === 401 || $http === 403) return ['status' => 'failed', 'reason' => 'auth_'.$http, 'halt' => true];
    if ($http >= 400 && $http < 500) return ['status' => 'failed', 'reason' => 'http_'.$http];
    return ['status' => 'unknown', 'reason' => 'remote_'.$http];
}

/* ---------- Сообщения и кнопки ---------- */

function mxb_site(): string {
    $base = rtrim((string)($GLOBALS['C']['site_url'] ?? ''), '/'); $p = parse_url($base);
    if (!is_array($p) || ($p['scheme'] ?? '') !== 'https' || empty($p['host']) || isset($p['user']) || isset($p['pass']) || isset($p['query']) || isset($p['fragment']) || preg_match('/[\x00-\x20\x7f\\\\]/', $base)) throw new RuntimeException('Некорректный HTTPS адрес приложения');
    return $base;
}
function mxb_link_button(string $text, string $route): array {
    if (!preg_match('/^(?:|new|t-[1-9][0-9]{0,14}|prof)$/D', $route)) throw new RuntimeException('Некорректная ссылка');
    return ['type' => 'link', 'text' => $text, 'url' => mxb_site().'/'.($route === '' ? '' : '#'.$route)];
}
function mxb_message(string $text, array $rows = []): array {
    $text = mxb_clip($text, MXB_TEXT_LIMIT);
    $m = ['text' => $text];
    $rows = array_values(array_filter($rows, fn($r) => is_array($r) && $r));
    if ($rows) $m['attachments'] = [['type' => 'inline_keyboard', 'payload' => ['buttons' => $rows]]];
    return $m;
}
/** Обрезка для показа (предпросмотр); исходный текст ответа не обрезается. */
function mxb_clip(string $text, int $limit): string {
    if (mb_strlen($text) <= $limit) return $text;
    return mb_substr($text, 0, $limit - 1).'…';
}
/** Кнопка-обратный вызов: в payload только непрозрачный ID, назначение хранится на сервере. */
function mxb_button(array $ctx, string $label, string $action, array $o = []): array {
    $tok = mxb_b64(random_bytes(16)); $ttl = (int)($o['ttl'] ?? MXB_ACTION_TTL);
    q('INSERT INTO mxb_actions(token_hash,bot_id,max_user,link_id,pairing_id,action,tid,gen,arg,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)',
        [hash('sha256', $tok), mxb_bot_id(), $ctx['user'], $o['link'] ?? ($ctx['link']['id'] ?? null), $o['pairing'] ?? null, $action, $o['tid'] ?? null, (int)($o['gen'] ?? 0), (string)($o['arg'] ?? ''), time() + $ttl]);
    return ['type' => 'callback', 'text' => mb_substr($label, 0, 64), 'payload' => 'mxb1.'.$tok];
}

/* ---------- Исходящая очередь ---------- */

function mxb_out(string $kind, string $maxUser, array $body, array $o = []): void {
    if (!in_array($kind, ['msg', 'answer', 'notify'], true) || mxb_user_id($maxUser) === null) throw new RuntimeException('Недопустимое исходящее сообщение');
    $now = time();
    q('INSERT IGNORE INTO mxb_outbox(okey,kind,link_id,max_user,callback_id,tid,body,state,next_at,cid,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
        [$o['okey'] ?? bin2hex(random_bytes(32)), $kind, $o['link'] ?? null, $maxUser, $o['callback_id'] ?? null, $o['tid'] ?? null, mxb_seal('outbox', json_encode($body, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR)), 'pending', $now, $o['cid'] ?? '', $now, $now]);
}
function mxb_suppress_link(int $linkId): void {
    q("UPDATE mxb_outbox SET state='suppressed',error_code='link_inactive',body=NULL,updated_at=? WHERE link_id=? AND state='pending'", [time(), $linkId]);
}

/* ---------- Связи ---------- */

function mxb_link_by_user(string $maxUser, bool $lock = false): ?array {
    $r = one("SELECT * FROM mxb_links WHERE bot_id=? AND active_user=?".($lock ? ' FOR UPDATE' : ''), [mxb_bot_id(), $maxUser]);
    return $r ?: null;
}
function mxb_link_for_uid(int $uid, bool $lock = false): ?array {
    $r = one("SELECT * FROM mxb_links WHERE bot_id=? AND active_uid=?".($lock ? ' FOR UPDATE' : ''), [mxb_bot_id(), $uid]);
    return $r ?: null;
}
function mxb_prefs(array $link): array {
    $p = json_decode((string)$link['prefs'], true); $p = is_array($p) ? $p : [];
    $o = [];
    foreach (MXB_PREFS_DEFAULT as $k => $d) $o[$k] = isset($p[$k]) ? (int)(bool)$p[$k] : $d;
    if (!mxb_allow_subj()) $o['subj'] = 0;
    return $o;
}
function mxb_link_revoke(int $linkId, string $reason): void {
    $now = time();
    q("UPDATE mxb_links SET state='revoked',active_uid=NULL,active_user=NULL,revoked_at=?,revoke_reason=? WHERE id=? AND state<>'revoked'", [$now, mb_substr($reason, 0, 32), $linkId]);
    mxb_suppress_link($linkId);
    q("UPDATE mxb_dialogs SET state='REVOKED',gen=gen+1,draft=NULL,draft_hash=NULL,tid=NULL,updated_at=? WHERE link_id=?", [$now, $linkId]);
    q('UPDATE mxb_actions SET expires_at=0 WHERE link_id=? AND used_at IS NULL', [$linkId]);
}
/** Актуальная проверка учётной записи для связи. Несовпадение эпохи — немедленный отзыв. */
function mxb_link_actor(array $link, bool $lock = false): ?array {
    if (!in_array($link['state'], ['active', 'suspended'], true)) return null;
    $u = one('SELECT * FROM users WHERE id=?'.($lock ? ' FOR UPDATE' : ''), [(int)$link['uid']]);
    if (!$u || !hash_equals((string)$link['epoch'], mxb_epoch($u)) || !mxb_actor_ok($u)) {
        mxb_link_revoke((int)$link['id'], !$u || !hash_equals((string)$link['epoch'], mxb_epoch($u)) ? 'security_epoch' : 'not_allowed');
        mxb_log('link', 'revoked', $u ? (int)$u['id'] : null, null, 'actor_check');
        return null;
    }
    return $u;
}
function mxb_dialog(int $linkId, bool $lock = false): array {
    $d = one('SELECT * FROM mxb_dialogs WHERE link_id=?'.($lock ? ' FOR UPDATE' : ''), [$linkId]);
    if (!$d) { q('INSERT IGNORE INTO mxb_dialogs(link_id,gen,state,updated_at) VALUES(?,1,"IDLE",?)', [$linkId, time()]); $d = one('SELECT * FROM mxb_dialogs WHERE link_id=?'.($lock ? ' FOR UPDATE' : ''), [$linkId]); }
    if ($d['state'] !== 'IDLE' && (int)$d['expires_at'] > 0 && (int)$d['expires_at'] < time()) {
        q("UPDATE mxb_dialogs SET state='IDLE',gen=gen+1,tid=NULL,draft=NULL,draft_hash=NULL,expires_at=0,updated_at=? WHERE link_id=?", [time(), $linkId]);
        $d = one('SELECT * FROM mxb_dialogs WHERE link_id=?', [$linkId]); $d['expired'] = 1;
    }
    return $d;
}
function mxb_dialog_set(int $linkId, string $state, ?int $tid = null, ?string $draft = null, int $ttl = MXB_DIALOG_TTL): int {
    q('UPDATE mxb_dialogs SET state=?,gen=gen+1,tid=?,draft=?,draft_hash=?,expires_at=?,updated_at=? WHERE link_id=?',
        [$state, $tid, $draft === null ? null : mxb_seal('draft|'.$linkId, $draft), $draft === null ? null : hash('sha256', $draft), $state === 'IDLE' ? 0 : time() + $ttl, time(), $linkId]);
    return (int)one('SELECT gen FROM mxb_dialogs WHERE link_id=?', [$linkId])['gen'];
}

/* ---------- Привязка: сайт ---------- */

const MXB_OPEN = ['wait_scan', 'code', 'claimed'];

function mxb_pair_current(int $uid): ?array {
    $p = one("SELECT * FROM mxb_pairings WHERE bot_id=? AND uid=? ORDER BY id DESC LIMIT 1", [mxb_bot_id(), $uid]);
    if ($p && in_array($p['state'], MXB_OPEN, true) && (int)$p['expires_at'] < time()) { mxb_pair_close((int)$p['id'], 'expired'); $p['state'] = 'expired'; }
    return $p ?: null;
}
function mxb_pair_close(int $id, string $state): void {
    q('UPDATE mxb_pairings SET state=?,open_uid=NULL,open_user=NULL,token_hash=NULL,done_at=? WHERE id=? AND state IN ("wait_scan","code","claimed")', [$state, time(), $id]);
    q('UPDATE mxb_actions SET expires_at=0 WHERE pairing_id=? AND used_at IS NULL', [$id]);
}
function mxb_site_guard(array $me): void {
    if (!mxb_enabled()) throw new MxbDenied('Подключение MAX сейчас недоступно.');
    if (!mxb_actor_ok($me)) throw new MxbDenied(($me['role'] ?? '') === 'c' ? 'Подключение MAX для вашей учётной записи пока недоступно.' : 'Для сотрудников используется действующий канал уведомлений MAX.');
}
/** Персональный QR / диплинк. Токен возвращается один раз и в БД хранится только HMAC. */
function mxb_pair_start(array $me, string $sess): array {
    mxb_site_guard($me);
    $bot = mxb_bot_name(); if ($bot === '') throw new MxbDenied('Ник бота не проверен администратором.');
    if (!mxb_rate('pair_start|'.$me['id'], 6, 600)) throw new MxbDenied('Слишком много попыток. Повторите через несколько минут.');
    $token = 'k1'.mxb_b64(random_bytes(32));
    $intent = bin2hex(random_bytes(16)); $now = time();
    mxb_tx(function () use ($me, $sess, $token, $intent, $now) {
        one('SELECT id FROM users WHERE id=? FOR UPDATE', [(int)$me['id']]);
        foreach (all('SELECT id FROM mxb_pairings WHERE bot_id=? AND open_uid=? FOR UPDATE', [mxb_bot_id(), (int)$me['id']]) as $old) mxb_pair_close((int)$old['id'], 'cancelled');
        q('INSERT INTO mxb_pairings(intent,kind,bot_id,token_hash,uid,sess,epoch,state,created_at,expires_at,open_uid) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
            [$intent, 'qr', mxb_bot_id(), mxb_hmac('qr', $token), (int)$me['id'], $sess, mxb_epoch($me), 'wait_scan', $now, $now + MXB_PAIR_TTL, (int)$me['id']]);
    });
    mxb_log('pair', 'start', (int)$me['id']);
    return ['intent' => $intent, 'url' => 'https://max.ru/'.rawurlencode($bot).'?start='.$token, 'expires_in' => MXB_PAIR_TTL];
}
/** Состояние для опроса сайта. Токен и полный MAX ID не возвращаются. */
function mxb_pair_view(array $me, string $sess): array {
    $link = mxb_link_for_uid((int)$me['id']);
    $out = ['enabled' => mxb_enabled() && mxb_actor_ok($me), 'bot' => mxb_bot_name(), 'linked' => null, 'pairing' => null, 'allow_subj' => mxb_allow_subj()];
    if ($link && mxb_link_actor($link)) {
        $out['linked'] = ['state' => $link['state'], 'masked' => mxb_mask($link['max_user']), 'name' => $link['max_name'], 'since' => (int)$link['verified_at'], 'prefs' => mxb_prefs($link)];
    }
    $p = mxb_pair_current((int)$me['id']);
    if ($p && ($p['sess'] === null || hash_equals((string)$p['sess'], $sess)) && ((int)$p['done_at'] === 0 || time() - (int)$p['done_at'] < 120)) {
        $sub = $p['state'];
        if ($p['state'] === 'claimed') $sub = !(int)$p['bot_ok'] ? 'wait_bot' : (!(int)$p['site_ok'] ? 'wait_site' : 'activating');
        $out['pairing'] = ['intent' => $p['intent'], 'kind' => $p['kind'], 'state' => $sub, 'expires_in' => max(0, (int)$p['expires_at'] - time()),
            'masked' => $p['max_user'] ? mxb_mask($p['max_user']) : null, 'name' => $p['max_user'] ? $p['max_name'] : null, 'site_ok' => (int)$p['site_ok'], 'bot_ok' => (int)$p['bot_ok']];
    }
    return $out;
}
function mxb_pair_lock_own(array $me, string $sess, string $intent): array {
    if (!preg_match('/^[a-f0-9]{32}$/D', $intent)) throw new MxbDenied('Операция не найдена.');
    $p = one('SELECT * FROM mxb_pairings WHERE intent=? AND bot_id=? AND uid=? FOR UPDATE', [$intent, mxb_bot_id(), (int)$me['id']]);
    if (!$p || $p['sess'] === null || !hash_equals((string)$p['sess'], $sess)) throw new MxbDenied('Операция не найдена или начата в другом сеансе.');
    if (!in_array($p['state'], MXB_OPEN, true)) throw new MxbDenied('Операция уже завершена.');
    if ((int)$p['expires_at'] < time()) { mxb_pair_close((int)$p['id'], 'expired'); throw new MxbDenied('Время подключения истекло. Начните заново.'); }
    return $p;
}
function mxb_pair_cancel(array $me, string $sess, string $intent): void {
    mxb_tx(function () use ($me, $sess, $intent) {
        $p = mxb_pair_lock_own($me, $sess, $intent); mxb_pair_close((int)$p['id'], 'cancelled');
        if ($p['max_user']) mxb_out('msg', $p['max_user'], mxb_message('Подключение отменено на сайте.'), ['cid' => mxb_cid()]);
    });
}
/** Ручной код из бота (резервный путь). */
function mxb_pair_code(array $me, string $sess, string $raw, string $ip): array {
    mxb_site_guard($me);
    if (!mxb_rate('code_uid|'.$me['id'], 5, 600) || !mxb_rate('code_ip|'.$ip, 20, 600) || !mxb_rate('code_all', 300, 600)) throw new MxbDenied('Слишком много попыток. Повторите позже.');
    $code = mxb_code_normalize($raw);
    $hash = $code === null ? null : mxb_hmac('code', $code);
    return mxb_tx(function () use ($me, $sess, $hash) {
        $p = $hash ? one("SELECT * FROM mxb_pairings WHERE token_hash=? AND bot_id=? AND kind='code' AND state='code' FOR UPDATE", [$hash, mxb_bot_id()]) : null;
        if (!$p || (int)$p['expires_at'] < time()) { if ($p) mxb_pair_close((int)$p['id'], 'expired'); throw new MxbDenied('Код неверный или устарел. Получите новый код в боте.'); }
        $other = mxb_link_by_user((string)$p['max_user']);
        if ($other && (int)$other['uid'] !== (int)$me['id']) { mxb_pair_close((int)$p['id'], 'conflict'); throw new MxbDenied('Этот MAX уже подключён к другой учётной записи.'); }
        one('SELECT id FROM users WHERE id=? FOR UPDATE', [(int)$me['id']]);
        foreach (all('SELECT id FROM mxb_pairings WHERE bot_id=? AND open_uid=? AND id<>? FOR UPDATE', [mxb_bot_id(), (int)$me['id'], (int)$p['id']]) as $old) mxb_pair_close((int)$old['id'], 'cancelled');
        q("UPDATE mxb_pairings SET uid=?,sess=?,epoch=?,state='claimed',token_hash=NULL,open_uid=? WHERE id=?", [(int)$me['id'], $sess, mxb_epoch($me), (int)$me['id'], (int)$p['id']]);
        $ctx = ['user' => (string)$p['max_user'], 'cid' => mxb_cid()];
        mxb_out('msg', $ctx['user'], mxb_message("Код принят на сайте.\nПодтвердите подключение MAX к учётной записи службы поддержки. Если подключение начали не вы — нажмите «Отмена».",
            [[mxb_button($ctx, '✅ Подтвердить подключение', 'pconfirm', ['pairing' => (int)$p['id'], 'ttl' => MXB_PAIR_TTL])], [mxb_button($ctx, 'Отмена', 'pcancel', ['pairing' => (int)$p['id'], 'ttl' => MXB_PAIR_TTL])]]), ['cid' => $ctx['cid']]);
        mxb_log('pair', 'code_claim', (int)$me['id']);
        return ['intent' => $p['intent'], 'masked' => mxb_mask((string)$p['max_user']), 'name' => $p['max_name']];
    });
}
function mxb_pair_site_confirm(array $me, string $sess, string $intent): array {
    mxb_site_guard($me);
    return mxb_tx(function () use ($me, $sess, $intent) {
        $p = mxb_pair_lock_own($me, $sess, $intent);
        if ($p['state'] !== 'claimed') throw new MxbDenied('Сначала отсканируйте QR-код или введите код из бота.');
        if (!hash_equals((string)$p['epoch'], mxb_epoch($me))) { mxb_pair_close((int)$p['id'], 'cancelled'); throw new MxbDenied('Данные учётной записи изменились. Начните подключение заново.'); }
        q('UPDATE mxb_pairings SET site_ok=1 WHERE id=?', [(int)$p['id']]); $p['site_ok'] = 1;
        if ((int)$p['bot_ok']) return ['state' => mxb_pair_activate($p)];
        return ['state' => 'wait_bot'];
    });
}

/* ---------- Привязка: бот ---------- */

/** bot_started с персональным payload: атомарный claim на конкретный MAX ID. */
function mxb_pair_claim_qr(array $ctx, string $tokenHash): array {
    $p = one("SELECT * FROM mxb_pairings WHERE token_hash=? AND bot_id=? AND kind='qr' FOR UPDATE", [$tokenHash, mxb_bot_id()]);
    if (!$p || !in_array($p['state'], ['wait_scan', 'claimed'], true)) return ['result' => 'unknown'];
    if ((int)$p['expires_at'] < time()) { mxb_pair_close((int)$p['id'], 'expired'); return ['result' => 'expired']; }
    if ($p['max_user'] !== null && $p['max_user'] !== $ctx['user']) { mxb_pair_close((int)$p['id'], 'conflict'); mxb_log('pair', 'conflict', (int)$p['uid']); return ['result' => 'conflict']; }
    $other = mxb_link_by_user($ctx['user']);
    if ($other && (int)$other['uid'] !== (int)$p['uid']) { mxb_pair_close((int)$p['id'], 'conflict'); return ['result' => 'busy']; }
    if ($p['max_user'] === null) {
        foreach (all('SELECT id FROM mxb_pairings WHERE bot_id=? AND open_user=? AND id<>? FOR UPDATE', [mxb_bot_id(), $ctx['user'], (int)$p['id']]) as $old) mxb_pair_close((int)$old['id'], 'cancelled');
        q("UPDATE mxb_pairings SET max_user=?,chat_id=?,max_name=?,state='claimed',open_user=? WHERE id=?", [$ctx['user'], $ctx['chat'], $ctx['name'] ?? '', $ctx['user'], (int)$p['id']]);
        mxb_log('pair', 'qr_claim', (int)$p['uid']);
    }
    return ['result' => 'claimed', 'pairing' => (int)$p['id'], 'bot_ok' => (int)$p['bot_ok']];
}
function mxb_pair_issue_code(array $ctx): ?string {
    if (!mxb_rate('code_issue|'.$ctx['user'], 5, 600)) return null;
    $code = mxb_code_new(); $now = time();
    foreach (all('SELECT id FROM mxb_pairings WHERE bot_id=? AND open_user=? FOR UPDATE', [mxb_bot_id(), $ctx['user']]) as $old) mxb_pair_close((int)$old['id'], 'cancelled');
    q('INSERT INTO mxb_pairings(intent,kind,bot_id,token_hash,max_user,chat_id,max_name,state,bot_ok,created_at,expires_at,open_user) VALUES(?,?,?,?,?,?,?,?,0,?,?,?)',
        [bin2hex(random_bytes(16)), 'code', mxb_bot_id(), mxb_hmac('code', $code), $ctx['user'], $ctx['chat'], $ctx['name'] ?? '', 'code', $now, $now + MXB_PAIR_TTL, $ctx['user']]);
    return $code;
}
/** Подтверждение в боте. Возвращает состояние: wait_site | done | ошибка. */
function mxb_pair_bot_confirm(array $ctx, int $pairingId): string {
    $p = one('SELECT * FROM mxb_pairings WHERE id=? AND bot_id=? FOR UPDATE', [$pairingId, mxb_bot_id()]);
    if (!$p || $p['max_user'] !== $ctx['user'] || $p['state'] !== 'claimed') return 'gone';
    if ((int)$p['expires_at'] < time()) { mxb_pair_close((int)$p['id'], 'expired'); return 'expired'; }
    q('UPDATE mxb_pairings SET bot_ok=1 WHERE id=?', [(int)$p['id']]); $p['bot_ok'] = 1;
    if (!(int)$p['site_ok']) return 'wait_site';
    return mxb_pair_activate($p);
}
/**
 * Активация после двух подтверждений. Вызывается в транзакции с заблокированной строкой pairing.
 * Порядок блокировок: users → mxb_links → mxb_pairings (pairing уже заблокирован вызывающим).
 */
function mxb_pair_activate(array $p): string {
    if (!(int)$p['bot_ok'] || !(int)$p['site_ok'] || $p['state'] !== 'claimed' || (int)$p['expires_at'] < time()) return 'not_ready';
    $u = one('SELECT * FROM users WHERE id=? FOR UPDATE', [(int)$p['uid']]);
    $sessOk = $u && $p['sess'] && one('SELECT id FROM sessions WHERE sh=? AND uid=?', [$p['sess'], (int)$u['id']]);
    if (!$u || !$sessOk || !hash_equals((string)$p['epoch'], mxb_epoch($u)) || !mxb_actor_ok($u)) { mxb_pair_close((int)$p['id'], 'cancelled'); mxb_log('pair', 'denied', (int)$p['uid']); return 'denied'; }
    $busy = mxb_link_by_user((string)$p['max_user'], true);
    if ($busy && (int)$busy['uid'] !== (int)$u['id']) { mxb_pair_close((int)$p['id'], 'conflict'); return 'conflict'; }
    $old = mxb_link_for_uid((int)$u['id'], true);
    if ($old) mxb_link_revoke((int)$old['id'], 'relinked');
    if ($busy && (!$old || (int)$busy['id'] !== (int)$old['id'])) mxb_link_revoke((int)$busy['id'], 'relinked');
    $now = time();
    q('INSERT INTO mxb_links(bot_id,uid,max_user,chat_id,max_name,state,epoch,prefs,active_uid,active_user,created_at,verified_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
        [mxb_bot_id(), (int)$u['id'], $p['max_user'], $p['chat_id'] ?? $p['max_user'], $p['max_name'], 'active', mxb_epoch($u), json_encode($old ? mxb_prefs($old) : MXB_PREFS_DEFAULT), (int)$u['id'], $p['max_user'], $now, $now]);
    $linkId = (int)db()->lastInsertId();
    q('INSERT INTO mxb_dialogs(link_id,gen,state,updated_at) VALUES(?,1,"IDLE",?)', [$linkId, $now]);
    q("UPDATE mxb_pairings SET state='done',open_uid=NULL,open_user=NULL,token_hash=NULL,done_at=? WHERE id=?", [$now, (int)$p['id']]);
    $ctx = ['user' => (string)$p['max_user'], 'cid' => mxb_cid(), 'link' => ['id' => $linkId]];
    mxb_out('msg', $ctx['user'], mxb_message("✅ MAX подключён к учётной записи службы поддержки.\nТеперь сюда будут приходить уведомления по вашим заявкам, и вы сможете отвечать на них.",
        [[mxb_button($ctx, '📋 Мои заявки', 'list', ['arg' => 'all:0'])], [mxb_button($ctx, '☰ Меню', 'menu')]]), ['cid' => $ctx['cid'], 'link' => $linkId]);
    q('INSERT INTO audit(uid,act,detail,ip,t) VALUES(?,?,?,?,?)', [(int)$u['id'], 'MAX: подключение', 'MAX '.mxb_mask((string)$p['max_user']), '', $now]);
    mxb_log('link', 'active', (int)$u['id']);
    return 'done';
}
function mxb_unlink(array $me, string $reason = 'user'): bool {
    return mxb_tx(function () use ($me, $reason) {
        one('SELECT id FROM users WHERE id=? FOR UPDATE', [(int)$me['id']]);
        $l = mxb_link_for_uid((int)$me['id'], true); if (!$l) return false;
        mxb_link_revoke((int)$l['id'], $reason);
        mxb_out('msg', (string)$l['max_user'], mxb_message("MAX отключён от учётной записи службы поддержки.\nРанее отправленные сообщения могут остаться в истории чата."), ['cid' => mxb_cid()]);
        q('INSERT INTO audit(uid,act,detail,ip,t) VALUES(?,?,?,?,?)', [(int)$me['id'], 'MAX: отключение', $reason, $_SERVER['REMOTE_ADDR'] ?? '', time()]);
        return true;
    });
}
function mxb_prefs_save(array $me, array $in): array {
    return mxb_tx(function () use ($me, $in) {
        $l = mxb_link_for_uid((int)$me['id'], true); if (!$l || !mxb_link_actor($l)) throw new MxbDenied('MAX не подключён.');
        $p = mxb_prefs($l);
        foreach (array_keys(MXB_PREFS_DEFAULT) as $k) if (array_key_exists($k, $in)) $p[$k] = (int)(bool)$in[$k];
        if (!mxb_allow_subj()) $p['subj'] = 0;
        q('UPDATE mxb_links SET prefs=? WHERE id=?', [json_encode($p), (int)$l['id']]);
        return $p;
    });
}

/* ---------- Уведомления клиенту ---------- */

/** Вызывается из ev_flush() внутри транзакции. Никогда не прерывает основную операцию. */
function mxb_enqueue_from_events(array $Q): void {
    try {
        if (!$Q || !mxb_enabled()) return;
        foreach ($Q as $tid => $list) {
            $kinds = [];
            foreach ($list as $e) {
                $t = $e['t'] ?? '';
                if ($t === 'operator_reply') $kinds['reply'] = 1;
                elseif ($t === 'closed' || ($t === 'status' && ($e['new'] ?? '') === 'resolved')) $kinds['solved'] = 1;
                elseif ($t === 'status' && ($e['new'] ?? '') === 'waiting') $kinds['wait'] = 1;
                elseif ($t === 'status') $kinds['status'] = 1;
            }
            if (!$kinds) continue;
            $t = one('SELECT id,uid,st,mto,subj FROM tickets WHERE id=?', [(int)$tid]);
            // Клиента не уведомляем о событиях, которые он вызвал сам (например, свой ответ).
            if (!$t || (int)($GLOBALS['me']['id'] ?? 0) === (int)$t['uid']) continue;
            $link = mxb_link_for_uid((int)$t['uid']);
            if (!$link || $link['state'] !== 'active') continue;
            $u = one('SELECT * FROM users WHERE id=?', [(int)$t['uid']]);
            if (!$u || !hash_equals((string)$link['epoch'], mxb_epoch($u)) || !mxb_actor_ok($u)) continue;
            $p = mxb_prefs($link);
            $kinds = array_filter($kinds, fn($v, $k) => !empty($p[$k]), ARRAY_FILTER_USE_BOTH);
            if (!$kinds) continue;
            $main = isset($kinds['solved']) ? 'solved' : (isset($kinds['wait']) ? 'wait' : (isset($kinds['reply']) ? 'reply' : 'status'));
            $text = ['solved' => '✅ Заявка №%d решена.', 'wait' => '💬 По заявке №%d ждём вашего ответа.', 'reply' => '💬 Новый ответ специалиста по заявке №%d.', 'status' => '🔄 Изменился статус заявки №%d: %s.'][$main];
            $text = sprintf($text, (int)$t['id'], STN[$t['st']] ?? '—');
            if ($main !== 'status' && isset($kinds['status'])) $text .= "\nСтатус: ".(STN[$t['st']] ?? '—');
            if (!empty($p['subj'])) $text .= "\nТема: ".mxb_clip(preg_replace('/\s+/u', ' ', (string)$t['subj']) ?? '', 200);
            $ctx = ['user' => (string)$link['max_user'], 'link' => $link];
            $rows = [];
            if ($t['st'] !== 'resolved' && $t['mto'] === null) $rows[] = [mxb_button($ctx, '✍️ Ответить', 'reply', ['tid' => (int)$t['id'], 'ttl' => MXB_NOTIFY_ACTION_TTL])];
            $rows[] = [mxb_link_button('Открыть заявку', 't-'.(int)$t['id'])];
            mxb_out('notify', $ctx['user'], mxb_message($text, $rows), ['link' => (int)$link['id'], 'tid' => (int)$t['id'], 'cid' => mxb_cid()]);
        }
    } catch (Throwable $e) {
        error_log('ITK MXB notify enqueue skipped: '.get_class($e));
    }
}
/** Перед отправкой уведомления: связь, эпоха, доступ к заявке. */
function mxb_notify_current(array $row): bool {
    $link = one('SELECT * FROM mxb_links WHERE id=?', [(int)$row['link_id']]);
    if (!$link || $link['state'] !== 'active' || $link['max_user'] !== $row['max_user'] || !mxb_link_actor($link)) return false;
    if ($row['tid'] !== null) {
        $t = one('SELECT t.*,u.oid uoid FROM tickets t JOIN users u ON u.id=t.uid WHERE t.id=?', [(int)$row['tid']]);
        $u = one('SELECT * FROM users WHERE id=?', [(int)$link['uid']]);
        if (!$t || !$u || (int)$t['uid'] !== (int)$u['id'] || !rc1717_can_ticket($u, $t)) return false;
    }
    return true;
}

/* ---------- Webhook: разбор и приём ---------- */

/** Нормализация события. null — безопасно игнорировать. Исключение — невалидная форма. */
function mxb_parse_update(array $u, string $botId): ?array {
    $type = $u['update_type'] ?? null;
    if (!is_string($type)) throw new InvalidArgumentException('update_type');
    if (!in_array($type, MXB_EVENTS, true)) return null;
    $ts = $u['timestamp'] ?? 0; if (!is_int($ts) || $ts < 0) throw new InvalidArgumentException('timestamp');
    $data = []; $stable = null; $user = null; $chat = null; $name = '';
    if ($type === 'message_created') {
        $m = $u['message'] ?? null; if (!is_array($m)) throw new InvalidArgumentException('message');
        $s = $m['sender'] ?? null; $r = $m['recipient'] ?? null; $b = $m['body'] ?? null;
        if (!is_array($s) || !is_array($r) || !is_array($b)) throw new InvalidArgumentException('message.parts');
        if (!empty($s['is_bot'])) return null;
        if (($r['chat_type'] ?? null) !== 'dialog') return null;
        $user = mxb_user_id($s['user_id'] ?? null); $chat = mxb_chat_id($r['chat_id'] ?? null);
        $mid = $b['mid'] ?? null; if (!is_string($mid) || $mid === '' || strlen($mid) > 160) throw new InvalidArgumentException('mid');
        $text = $b['text'] ?? '';
        if ($text !== null && !is_string($text)) throw new InvalidArgumentException('text');
        $text = (string)$text; if (!mb_check_encoding($text, 'UTF-8')) throw new InvalidArgumentException('utf8');
        $data = ['text' => $text, 'att' => is_array($b['attachments'] ?? null) && $b['attachments'] ? 1 : 0, 'fwd' => isset($m['link']) ? 1 : 0];
        $stable = 'mid:'.$mid; $name = mxb_name($s);
    } elseif ($type === 'message_callback') {
        $c = $u['callback'] ?? null; if (!is_array($c)) throw new InvalidArgumentException('callback');
        $cb = $c['callback_id'] ?? null; if (!is_string($cb) || $cb === '' || strlen($cb) > 128 || !preg_match('/^[\x21-\x7e]+$/D', $cb)) throw new InvalidArgumentException('callback_id');
        $cu = $c['user'] ?? null; if (!is_array($cu)) throw new InvalidArgumentException('callback.user');
        if (!empty($cu['is_bot'])) return null;
        $user = mxb_user_id($cu['user_id'] ?? null);
        $m = $u['message'] ?? null;
        if (is_array($m)) { if ((($m['recipient']['chat_type'] ?? 'dialog')) !== 'dialog') return null; $chat = mxb_chat_id($m['recipient']['chat_id'] ?? null); }
        $pl = $c['payload'] ?? null;
        $data = ['cb' => $cb, 'token' => is_string($pl) && preg_match('/^mxb1\.([A-Za-z0-9_-]{22})$/D', $pl, $mm) ? $mm[1] : null];
        $stable = 'cb:'.$cb; $name = mxb_name($cu);
    } else {
        $us = $u['user'] ?? null; if (!is_array($us)) throw new InvalidArgumentException('user');
        if (!empty($us['is_bot'])) return null;
        $user = mxb_user_id($us['user_id'] ?? null); $chat = mxb_chat_id($u['chat_id'] ?? null); $name = mxb_name($us);
        if ($type === 'bot_started') {
            $pl = $u['payload'] ?? null;
            if ($pl !== null && (!is_string($pl) || strlen($pl) > 512)) throw new InvalidArgumentException('payload');
            // Исходный payload не сохраняется: только HMAC персонального токена.
            $data = ['qr' => is_string($pl) && preg_match('/^k1[A-Za-z0-9_-]{43}$/D', $pl) ? mxb_hmac('qr', $pl) : null, 'has_payload' => is_string($pl) && $pl !== '' ? 1 : 0];
            $fp = is_string($pl) ? hash('sha256', $pl) : '-';
        } else { $fp = '-'; }
        $stable = 'fp:'.$ts.':'.$user.':'.$chat.':'.$fp;
    }
    if ($user === null) throw new InvalidArgumentException('user_id');
    if ($user === $botId) return null;
    if ($chat === null) $chat = $user;
    return ['kind' => $type, 'key' => hash('sha256', $botId.'|'.$type.'|'.$stable), 'user' => $user, 'chat' => $chat, 'ts' => $ts, 'name' => $name, 'data' => $data];
}
/** Долговечная запись входящего события. true — записано или подтверждённый дубль. */
function mxb_inbox_store(array $ev): array {
    $cid = mxb_cid();
    $payload = mxb_seal('inbox', json_encode(['data' => $ev['data'], 'name' => $ev['name']], JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR));
    try {
        q('INSERT INTO mxb_inbox(event_key,kind,max_user,chat_id,payload,state,cid,received_at,event_at) VALUES(?,?,?,?,?,?,?,?,?)',
            [$ev['key'], $ev['kind'], $ev['user'], $ev['chat'], $payload, 'pending', $cid, time(), $ev['ts']]);
        return ['stored' => true, 'duplicate' => false, 'cid' => $cid];
    } catch (PDOException $e) {
        // Only a confirmed existing event is a duplicate; other DB failures must reach the webhook as 503.
        if ((int)($e->errorInfo[1] ?? 0) !== 1062 || !one('SELECT id FROM mxb_inbox WHERE event_key=?', [$ev['key']])) throw $e;
        return ['stored' => false, 'duplicate' => true, 'cid' => $cid];
    }
}

/* ---------- Worker ---------- */

function mxb_worker(float $budget = 15.0, int $maxIn = 40, int $maxOut = 40): array {
    global $C;
    $sum = ['in' => 0, 'out' => 0, 'sent' => 0, 'failed' => 0, 'unknown' => 0, 'retry' => 0, 'errors' => 0];
    if (!mxb_ready()) return $sum + ['skipped' => 'schema'];
    $lock = 'itklik_mxb_'.substr(hash('sha256', (string)$C['db_name']), 0, 32);
    $got = one('SELECT GET_LOCK(?,0) ok', [$lock])['ok'] ?? null;
    if ($got !== 1 && $got !== '1') return $sum + ['busy' => 1];
    $deadline = microtime(true) + $budget;
    try {
        $now = time();
        // Прерванная обработка входящего: повтор допустим (запись идемпотентна по ledger).
        q("UPDATE mxb_inbox SET state='pending' WHERE state='processing' AND lease_until<?", [$now]);
        // Прерванная отправка: исход неизвестен, автоматически не повторяется.
        q("UPDATE mxb_outbox SET state='unknown',error_code='interrupted',updated_at=? WHERE state='processing' AND lease_until<?", [$now, $now]);
        if (mxb_enabled()) {
            for ($i = 0; $i < $maxIn && microtime(true) < $deadline; $i++) {
                $row = one("SELECT * FROM mxb_inbox WHERE state='pending' ORDER BY kind='message_callback' DESC,id LIMIT 1");
                if (!$row) break;
                if (!q("UPDATE mxb_inbox SET state='processing',tries=tries+1,lease_until=? WHERE id=? AND state='pending'", [time() + 60, (int)$row['id']])->rowCount()) continue;
                $sum['in']++;
                mxb_inbox_process($row, $sum);
            }
            if (mxb_setting('mxb_halt') === '') {
                $paced = 0.0; $perUser = [];
                for ($i = 0; $i < $maxOut && microtime(true) < $deadline; $i++) {
                    $row = one("SELECT * FROM mxb_outbox WHERE state='pending' AND next_at<=? ORDER BY kind='answer' DESC,id LIMIT 1", [time()]);
                    if (!$row) break;
                    // Общий потолок проекта 10 rps (8 на этот канал), 2/с на диалог.
                    $wait = max($paced + 0.125, ($perUser[$row['max_user']] ?? 0) + 0.5) - microtime(true);
                    if ($wait > 0) usleep((int)($wait * 1e6));
                    if (!q("UPDATE mxb_outbox SET state='processing',tries=tries+1,lease_until=?,updated_at=? WHERE id=? AND state='pending'", [time() + 60, time(), (int)$row['id']])->rowCount()) continue;
                    $paced = $perUser[$row['max_user']] = microtime(true);
                    $sum['out']++;
                    $st = mxb_outbox_send($row);
                    $sum[$st] = ($sum[$st] ?? 0) + 1;
                    if (mxb_setting('mxb_halt') !== '') break;
                }
            }
        }
        if (random_int(1, 5) === 1 || !empty($GLOBALS['mxb_force_cleanup'])) mxb_cleanup(time());
        setcfg('mxb_hb', (string)time());
        setcfg('mxb_last', json_encode(['at' => time()] + $sum));
    } finally {
        q('SELECT RELEASE_LOCK(?)', [$lock]);
    }
    return $sum;
}
function mxb_inbox_process(array $row, array &$sum): void {
    $cid = (string)$row['cid'];
    try {
        $p = json_decode((string)mxb_open('inbox', (string)$row['payload']), true);
        if (!is_array($p)) throw new RuntimeException('payload');
        $ctx = ['user' => (string)$row['max_user'], 'chat' => (string)$row['chat_id'], 'cid' => $cid, 'name' => (string)($p['name'] ?? ''), 'answered' => false];
        $GLOBALS['me'] = null;
        mxb_tx(function () use ($row, $p, &$ctx) {
            // Business effects and acknowledgement share one transaction.
            mxb_dispatch((string)$row['kind'], (array)($p['data'] ?? []), $ctx);
            if (q("UPDATE mxb_inbox SET state='done',processed_at=?,lease_until=0,error_code=NULL WHERE id=? AND state='processing'", [time(), (int)$row['id']])->rowCount() !== 1) {
                throw new RuntimeException('inbox_state_changed');
            }
        });
    } catch (Throwable $e) {
        $sum['errors']++;
        $dead = !($e instanceof MxbRetry) && (int)$row['tries'] + 1 >= MXB_MAX_TRIES;
        q('UPDATE mxb_inbox SET state=?,lease_until=0,error_code=? WHERE id=?', [$dead ? 'dead' : 'pending', substr(get_class($e), 0, 40), (int)$row['id']]);
        mxb_log('inbox', $dead ? 'dead' : 'retry', null, null, get_class($e), $cid);
        error_log('ITK MXB inbox '.$row['id'].' '.get_class($e).' at '.basename($e->getFile()).':'.$e->getLine());
    } finally {
        $GLOBALS['me'] = null;
    }
}
function mxb_outbox_send(array $row): string {
    $id = (int)$row['id']; $tries = (int)$row['tries'] + 1; $now = time();
    $fin = function (string $state, string $reason, ?string $mid = null, int $next = 0) use ($id) {
        q('UPDATE mxb_outbox SET state=?,error_code=?,remote_mid=?,next_at=?,lease_until=0,updated_at=?,body=IF(?="pending",body,NULL) WHERE id=? AND state="processing"', [$state, $reason, $mid, $next, time(), $state, $id]);
        return $state;
    };
    try {
        if ($row['kind'] === 'notify' && !mxb_notify_current($row)) { $fin('suppressed', 'not_current'); return 'suppressed'; }
        if ($row['kind'] === 'msg' && $row['link_id'] !== null) {
            $l = one('SELECT state,max_user FROM mxb_links WHERE id=?', [(int)$row['link_id']]);
            if (!$l || $l['state'] === 'revoked' || $l['max_user'] !== $row['max_user']) { $fin('suppressed', 'link_inactive'); return 'suppressed'; }
        }
        $body = json_decode((string)mxb_open('outbox', (string)$row['body']), true);
        if (!is_array($body)) { $fin('failed', 'body'); return 'failed'; }
        if ($row['kind'] === 'answer') { $path = '/answers?callback_id='.rawurlencode((string)$row['callback_id']); $req = ['message' => $body]; }
        else { $path = '/messages?user_id='.rawurlencode((string)$row['max_user']).'&disable_link_preview=true'; $req = $body; }
        $token = mxb_token();
    } catch (Throwable $e) { $fin('failed', 'preflight'); return 'failed'; }
    try { $d = mxb_decision(mxb_http('POST', $path, $req, $token), (string)$row['kind'], $tries); }
    catch (Throwable $e) { $d = ['status' => 'unknown', 'reason' => 'transport_uncertain']; }
    if (!empty($d['halt'])) { setcfg('mxb_halt', json_encode(['at' => time(), 'reason' => $d['reason']])); mxb_log('outbox', 'halt', null, null, $d['reason'], (string)$row['cid']); }
    if ($d['status'] === 'retry') {
        $after = (int)($d['after'] ?? 0); $back = min(3600, 30 * 2 ** min(6, $tries - 1)) + random_int(0, 15);
        $fin('pending', $d['reason'], null, $now + max($after, $back)); return 'retry';
    }
    // Ответ на callback, не доставленный по истечении, заменяется обычным сообщением.
    if ($row['kind'] === 'answer' && $d['status'] === 'failed' && empty($d['halt'])) {
        mxb_out('msg', (string)$row['max_user'], $body, ['link' => $row['link_id'] ?? null, 'cid' => (string)$row['cid']]);
    }
    if ($d['status'] !== 'sent') mxb_log('outbox', $d['status'], null, $row['tid'] !== null ? (int)$row['tid'] : null, $d['reason'], (string)$row['cid']);
    return $fin($d['status'], $d['reason'], $d['mid'] ?? null);
}
/** Сроки хранения (проектные, раздел 17). Основная история заявок не затрагивается. */
function mxb_cleanup(int $now): void {
    q("UPDATE mxb_inbox SET payload=NULL WHERE state='done' AND processed_at<?", [$now - 86400]);
    q("UPDATE mxb_inbox SET payload=NULL WHERE state='dead' AND received_at<?", [$now - 7 * 86400]);
    q("DELETE FROM mxb_inbox WHERE state IN ('done','dead') AND received_at<?", [$now - 90 * 86400]);
    q("DELETE FROM mxb_outbox WHERE state IN ('sent','suppressed','failed','unknown') AND updated_at<?", [$now - 30 * 86400]);
    q('DELETE FROM mxb_actions WHERE expires_at<?', [$now - 86400]);
    q('DELETE FROM mxb_rate WHERE t<?', [$now - 86400]);
    q('DELETE FROM mxb_ops WHERE created_at<?', [$now - 90 * 86400]);
    q('DELETE FROM mxb_log WHERE t<?', [$now - 30 * 86400]);
    foreach (all("SELECT id FROM mxb_pairings WHERE state IN ('wait_scan','code','claimed') AND expires_at<? LIMIT 200", [$now]) as $p) mxb_pair_close((int)$p['id'], 'expired');
    q("DELETE FROM mxb_pairings WHERE state NOT IN ('wait_scan','code','claimed') AND created_at<?", [$now - 30 * 86400]);
    q("UPDATE mxb_dialogs SET state='IDLE',gen=gen+1,tid=NULL,draft=NULL,draft_hash=NULL,expires_at=0 WHERE state<>'IDLE' AND state<>'REVOKED' AND expires_at>0 AND expires_at<?", [$now]);
}

/* ---------- Администрирование и диагностика ---------- */

function mxb_admin_state(): array {
    $ready = mxb_ready(); $o = ['ready' => $ready, 'version' => MXB_VERSION, 'mode' => mxb_mode(), 'bot_id' => mxb_bot_id() !== '' ? mxb_mask(mxb_bot_id()) : '', 'bot_name' => mxb_bot_name(),
        'token_set' => mxb_setting('mxb_token') !== '', 'token_src' => mxb_token_src(), 'staff_token' => mxb_staff_token() !== '', 'secret_set' => mxb_secret() !== '', 'pilot' => mxb_pilot(), 'allow_subj' => mxb_allow_subj(),
        'webhook_url' => '', 'subscribed' => mxb_setting('mxb_sub_at') !== '', 'halt' => json_decode(mxb_setting('mxb_halt', 'null'), true),
        'heartbeat' => (int)mxb_setting('mxb_hb', '0'), 'last' => json_decode(mxb_setting('mxb_last', '{}'), true) ?: [], 'fast' => function_exists('fastcgi_finish_request')];
    try { $o['webhook_url'] = mxb_site().'/max_webhook.php'; } catch (Throwable $e) {}
    if (!$ready) return $o;
    $o['inbox'] = array_column(all('SELECT state,COUNT(*) n FROM mxb_inbox GROUP BY state'), 'n', 'state');
    $o['outbox'] = array_column(all('SELECT state,COUNT(*) n FROM mxb_outbox GROUP BY state'), 'n', 'state');
    $o['oldest_pending'] = (int)(one("SELECT MIN(received_at) m FROM mxb_inbox WHERE state='pending'")['m'] ?? 0);
    $o['links'] = (int)one("SELECT COUNT(*) n FROM mxb_links WHERE state='active'")['n'];
    $o['problems'] = all("SELECT o.id,o.kind,o.state,o.error_code,o.tid,o.updated_at,l.uid FROM mxb_outbox o LEFT JOIN mxb_links l ON l.id=o.link_id WHERE o.state IN ('failed','unknown') ORDER BY o.id DESC LIMIT 30");
    $o['log'] = all('SELECT t,cid,kind,outcome,uid,tid,detail FROM mxb_log ORDER BY id DESC LIMIT 50');
    $o['linked'] = array_map(fn($r) => ['uid' => (int)$r['uid'], 'name' => $r['name'], 'state' => $r['state'], 'masked' => mxb_mask($r['max_user']), 'since' => (int)$r['verified_at']],
        all("SELECT l.uid,l.state,l.max_user,l.verified_at,u.name FROM mxb_links l JOIN users u ON u.id=l.uid WHERE l.state IN ('active','suspended') ORDER BY l.id DESC LIMIT 200"));
    return $o;
}
function mxb_admin_save(array $in): void {
    $mode = (string)($in['mode'] ?? 'off'); if (!in_array($mode, ['off', 'pilot', 'clients'], true)) throw new MxbDenied('Неизвестный режим');
    $pilot = []; foreach ((array)($in['pilot'] ?? []) as $id) { $id = (int)$id; if ($id > 0) $pilot[$id] = $id; }
    if (count($pilot) > 50) throw new MxbDenied('В пилоте не более 50 пользователей');
    if ($pilot) { $n = (int)one('SELECT COUNT(*) n FROM users WHERE role="c" AND status="on" AND id IN ('.implode(',', array_fill(0, count($pilot), '?')).')', array_values($pilot))['n']; if ($n !== count($pilot)) throw new MxbDenied('В пилот можно включить только активных клиентов'); }
    $token = trim((string)($in['token'] ?? ''));
    if ($token !== '' && !preg_match('/^[A-Za-z0-9._~+\/=\-]{20,512}$/D', $token)) throw new MxbDenied('Неверный формат токена');
    $useStaff = !empty($in['use_staff']) && $token === '';
    if ($useStaff && mxb_staff_token() === '') throw new MxbDenied('Бот уведомлений сотрудникам не настроен');
    if ($mode !== 'off' && (mxb_bot_id() === '' || mxb_bot_name() === '') && $token === '') throw new MxbDenied(mxb_token() === '' ? 'Сначала сохраните токен и проверьте бота' : 'Сначала нажмите «Проверить бота»');
    if ($mode === 'pilot' && !$pilot) throw new MxbDenied('Укажите участников пилота');
    mxb_tx(function () use ($mode, $pilot, $token, $in, $useStaff) {
        $switch = $token !== '' || ($useStaff && mxb_own_token() !== '');
        if ($token !== '') setcfg('mxb_token', enc($token)); elseif ($useStaff) setcfg('mxb_token', '');
        if ($switch) { setcfg('mxb_bot_id', ''); setcfg('mxb_bot_name', ''); setcfg('mxb_halt', ''); }
        setcfg('mxb_mode', ($switch && $mode !== 'off') ? 'off' : $mode);
        setcfg('mxb_pilot', json_encode(array_values($pilot)));
        setcfg('mxb_allow_subj', !empty($in['allow_subj']) ? '1' : '0');
        audit('MAX диалог: настройки', 'Режим: '.$mode.'; пилот: '.count($pilot).($token !== '' ? '; токен заменён' : ($switch ? '; токен бота сотрудников' : '')));
    });
}
/** GET /me — проверка токена и фиксация идентичности бота. */
function mxb_admin_check(): array {
    $r = mxb_http('GET', '/me');
    if ((int)$r['http'] !== 200) throw new MxbDenied('MAX не подтвердил токен (HTTP '.(int)$r['http'].($r['errno'] ? ', сеть '.(int)$r['errno'] : '').')');
    $id = mxb_user_id($r['data']['user_id'] ?? null); $name = (string)($r['data']['username'] ?? '');
    if ($id === null || !preg_match('/^[A-Za-z0-9_.-]{2,64}$/D', $name) || empty($r['data']['is_bot'])) throw new MxbDenied('Ответ MAX не похож на бота');
    $prev = mxb_bot_id();
    if ($prev !== '' && $prev !== $id) throw new MxbDenied('Токен принадлежит другому боту. '.(mxb_token_src() === 'staff' ? 'Токен бота сотрудников был заменён — отметьте «Использовать бот уведомлений сотрудникам» и сохраните.' : 'Сохраните токен заново.'));
    setcfg('mxb_bot_id', $id); setcfg('mxb_bot_name', $name); setcfg('mxb_halt', '');
    audit('MAX диалог: проверка бота', '@'.$name);
    $subs = mxb_http('GET', '/subscriptions');
    $list = [];
    foreach ((array)($subs['data']['subscriptions'] ?? []) as $s) if (is_array($s) && is_string($s['url'] ?? null)) $list[] = ['url' => $s['url'], 'types' => $s['update_types'] ?? null];
    return ['bot_name' => $name, 'bot_id' => mxb_mask($id), 'subscriptions' => $list];
}
function mxb_admin_subscribe(): array {
    if (mxb_bot_id() === '') throw new MxbDenied('Сначала проверьте бота');
    $url = mxb_site().'/max_webhook.php';
    $subs = mxb_http('GET', '/subscriptions');
    foreach ((array)($subs['data']['subscriptions'] ?? []) as $s) if (is_array($s) && is_string($s['url'] ?? null) && $s['url'] !== $url) throw new MxbDenied('У бота уже есть другая подписка: '.$s['url'].'. Чужую подписку не заменяем — снимите её вручную.');
    $secret = bin2hex(random_bytes(32));
    $r = mxb_http('POST', '/subscriptions', ['url' => $url, 'update_types' => MXB_EVENTS, 'secret' => $secret]);
    if ((int)$r['http'] !== 200 || ($r['data']['success'] ?? null) !== true) throw new MxbDenied('MAX не принял подписку (HTTP '.(int)$r['http'].'): '.mb_substr((string)($r['data']['message'] ?? ''), 0, 160));
    setcfg('mxb_secret', enc($secret)); setcfg('mxb_sub_at', (string)time());
    audit('MAX диалог: подписка webhook', $url);
    return ['url' => $url];
}
function mxb_admin_unsubscribe(): array {
    $url = mxb_site().'/max_webhook.php';
    $r = mxb_http('DELETE', '/subscriptions?url='.rawurlencode($url));
    if ((int)$r['http'] !== 200) throw new MxbDenied('MAX не подтвердил отписку (HTTP '.(int)$r['http'].')');
    setcfg('mxb_sub_at', ''); setcfg('mxb_mode', 'off');
    audit('MAX диалог: отписка webhook', $url);
    return ['ok' => 1];
}
function mxb_admin_outbox_act(int $id, string $act): void {
    if (!in_array($act, ['retry', 'discard'], true)) throw new MxbDenied('Неизвестное действие');
    $r = one("SELECT * FROM mxb_outbox WHERE id=? AND state IN ('failed','unknown') FOR UPDATE", [$id]);
    if (!$r) throw new MxbDenied('Запись не найдена или уже обработана');
    if ($act === 'retry' && $r['body'] === null) throw new MxbDenied('Содержимое уже удалено, повтор невозможен');
    q('UPDATE mxb_outbox SET state=?,next_at=?,error_code=?,updated_at=? WHERE id=?', [$act === 'retry' ? 'pending' : 'suppressed', time(), $act === 'retry' ? 'manual_retry' : 'manual_discard', time(), $id]);
    audit('MAX диалог: очередь', $act.' #'.$id);
}
function mxb_admin_revoke(int $uid): void {
    mxb_tx(function () use ($uid) {
        $l = mxb_link_for_uid($uid, true); if (!$l) throw new MxbDenied('Связь не найдена');
        mxb_link_revoke((int)$l['id'], 'admin');
        audit('MAX диалог: отзыв связи', 'Пользователь #'.$uid);
    });
}
/** Обезличенный диагностический отчёт: без токенов, текстов и MAX ID. */
function mxb_diag_report(): array {
    $s = mxb_admin_state();
    unset($s['linked'], $s['bot_id']);
    $s['log'] = array_map(fn($r) => ['t' => (int)$r['t'], 'kind' => $r['kind'], 'outcome' => $r['outcome'], 'detail' => $r['detail']], $s['log'] ?? []);
    $s['problems'] = array_map(fn($r) => ['kind' => $r['kind'], 'state' => $r['state'], 'error' => $r['error_code'], 'at' => (int)$r['updated_at']], $s['problems'] ?? []);
    $s['php'] = PHP_VERSION; $s['sapi'] = PHP_SAPI; $s['generated'] = time();
    return $s;
}
