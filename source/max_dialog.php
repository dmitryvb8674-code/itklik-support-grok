<?php
// 1.7.18 «Диалог»: обработка событий бота MAX, диалоговый автомат, список заявок и ответ.
// Вызывается worker'ом внутри транзакции (mxb_tx). Внешние вызовы здесь не выполняются:
// все ответы пользователю пишутся в mxb_outbox и отправляются после commit.
if (realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) { http_response_code(404); exit; }

const MXB_PAGE = 5;

/** Один ответ на событие: для callback — правка исходного сообщения через /answers, иначе новое сообщение. */
function mxb_say(array &$ctx, string $text, array $rows = []): void {
    $m = mxb_message($text, $rows);
    if (!empty($ctx['callback_id']) && empty($ctx['answered'])) {
        mxb_out('answer', $ctx['user'], $m, ['callback_id' => $ctx['callback_id'], 'link' => $ctx['link']['id'] ?? null, 'cid' => $ctx['cid']]);
        $ctx['answered'] = true; return;
    }
    mxb_out('msg', $ctx['user'], $m, ['link' => $ctx['link']['id'] ?? null, 'cid' => $ctx['cid']]);
}

function mxb_dispatch(string $kind, array $data, array &$ctx): void {
    if (!mxb_rate('ev|'.$ctx['user'], 30, 60)) { mxb_log('inbox', 'rate_limited', null, null, $kind, $ctx['cid']); return; }
    $ctx['link'] = mxb_link_by_user($ctx['user'], true);
    $ctx['actor'] = $ctx['link'] ? mxb_link_actor($ctx['link'], true) : null;
    if ($ctx['link'] && !$ctx['actor']) {
        $ctx['link'] = null;
        if ($kind !== 'bot_stopped' && $kind !== 'dialog_removed') mxb_say($ctx, "Подключение MAX отключено: изменились данные учётной записи или доступ.\nПодключите MAX заново в профиле на сайте.", [[mxb_link_button('Открыть профиль', 'prof')]]);
        if ($kind !== 'bot_started') return;
    }
    switch ($kind) {
        case 'bot_started': mxb_on_start($data, $ctx); return;
        case 'bot_stopped':
        case 'dialog_removed': mxb_on_stopped($ctx); return;
        case 'message_created': mxb_on_text($data, $ctx); return;
        case 'message_callback': $ctx['callback_id'] = (string)($data['cb'] ?? ''); mxb_on_callback($data, $ctx); return;
    }
}

/* ---------- Жизненный цикл диалога ---------- */

function mxb_on_start(array $data, array &$ctx): void {
    if (!empty($data['qr'])) {
        $r = mxb_pair_claim_qr($ctx, (string)$data['qr']);
        switch ($r['result']) {
            case 'claimed':
                if ($r['bot_ok']) { mxb_say($ctx, 'Подключение уже подтверждено в MAX. Завершите его на сайте.'); return; }
                mxb_say($ctx, "Подключение MAX к учётной записи службы поддержки.\nНажмите «Подтвердить», если это вы начали подключение на сайте. Не пересылайте QR-код другим людям.",
                    [[mxb_button($ctx, '✅ Подтвердить подключение', 'pconfirm', ['pairing' => $r['pairing'], 'ttl' => MXB_PAIR_TTL])], [mxb_button($ctx, 'Отмена', 'pcancel', ['pairing' => $r['pairing'], 'ttl' => MXB_PAIR_TTL])]]);
                return;
            case 'expired': mxb_say($ctx, 'QR-код устарел. Обновите QR-код на сайте и отсканируйте снова.'); return;
            case 'conflict': mxb_say($ctx, 'Этот QR-код уже использован другим аккаунтом MAX и отменён. Обновите QR-код на сайте.'); return;
            case 'busy': mxb_say($ctx, 'Этот MAX уже подключён к другой учётной записи. Сначала отключите его в настройках бота или в профиле на сайте.'); return;
            default: mxb_say($ctx, 'Ссылка для подключения недействительна. Обновите QR-код на сайте.'); return;
        }
    }
    if ($ctx['link'] && $ctx['link']['state'] === 'suspended') {
        mxb_say($ctx, "С возвращением! Уведомления были приостановлены, потому что диалог с ботом был остановлен.\nВозобновить уведомления?",
            [[mxb_button($ctx, '▶️ Возобновить', 'resume')], [mxb_button($ctx, '☰ Меню', 'menu')]]);
        return;
    }
    $ctx['link'] ? mxb_screen_menu($ctx) : mxb_screen_unbound($ctx);
}
/** bot_stopped / dialog_removed: доставка приостанавливается, диалог аннулируется. Связь не отзывается. */
function mxb_on_stopped(array &$ctx): void {
    foreach (all('SELECT id FROM mxb_pairings WHERE bot_id=? AND open_user=? FOR UPDATE', [mxb_bot_id(), $ctx['user']]) as $p) mxb_pair_close((int)$p['id'], 'cancelled');
    if (!$ctx['link']) return;
    q("UPDATE mxb_links SET state='suspended' WHERE id=? AND state='active'", [(int)$ctx['link']['id']]);
    mxb_suppress_link((int)$ctx['link']['id']);
    mxb_dialog_set((int)$ctx['link']['id'], 'IDLE');
    mxb_log('link', 'suspended', (int)$ctx['link']['uid'], null, '', $ctx['cid']);
}

/* ---------- Текстовые сообщения ---------- */

function mxb_on_text(array $data, array &$ctx): void {
    $text = trim((string)($data['text'] ?? ''));
    $cmd = mb_strtolower($text);
    if (in_array($cmd, ['/start', '/menu', 'меню', 'menu', 'начать'], true)) { if ($ctx['link']) mxb_dialog_reset($ctx); $ctx['link'] ? mxb_screen_menu($ctx) : mxb_screen_unbound($ctx); return; }
    if (in_array($cmd, ['/help', 'помощь', 'help'], true)) { mxb_screen_help($ctx); return; }
    if (in_array($cmd, ['/cancel', 'отмена', 'cancel'], true)) { if ($ctx['link']) mxb_dialog_reset($ctx); mxb_say($ctx, 'Действие отменено.', [[mxb_button($ctx, '☰ Меню', 'menu')]]); return; }
    if (!$ctx['link']) { mxb_screen_unbound($ctx); return; }
    if ($ctx['link']['state'] === 'suspended') { q("UPDATE mxb_links SET state='active' WHERE id=? AND state='suspended'", [(int)$ctx['link']['id']]); $ctx['link']['state'] = 'active'; }
    $d = mxb_dialog((int)$ctx['link']['id'], true);
    if (!empty($data['att'])) {
        $route = $d['tid'] ? 't-'.(int)$d['tid'] : '';
        mxb_say($ctx, "Файлы, фото и голосовые сообщения через MAX пока не принимаются, в заявку ничего не записано.\nПриложите файл на сайте".($d['tid'] ? ' в заявке №'.(int)$d['tid'] : '').'.'.($text !== '' ? "\nТекст из этого сообщения тоже не сохранён — отправьте его отдельным сообщением без вложения." : ''),
            [[mxb_link_button($d['tid'] ? 'Открыть заявку' : 'Открыть сайт', $route)]]);
        return;
    }
    if (in_array($d['state'], ['AWAIT_TEXT', 'CONFIRM_REPLY'], true) && $d['tid']) {
        $tid = (int)$d['tid'];
        if ($text === '') { mxb_say($ctx, 'Пустое сообщение. Напишите текст ответа или нажмите /cancel.'); return; }
        $len = mb_strlen($text);
        if ($len > MXB_REPLY_LIMIT) { mxb_say($ctx, "Ответ слишком длинный: $len символов, допускается до ".MXB_REPLY_LIMIT.".\nСократите текст или ответьте на сайте.", [[mxb_link_button('Открыть заявку', 't-'.$tid)]]); return; }
        $t = mxb_ticket_for($ctx, $tid);
        if (!$t) { mxb_dialog_reset($ctx); mxb_say($ctx, 'Заявка недоступна.', [[mxb_button($ctx, '📋 Мои заявки', 'list', ['arg' => 'all:0'])]]); return; }
        $gen = mxb_dialog_set((int)$ctx['link']['id'], 'CONFIRM_REPLY', $tid, $text, MXB_DRAFT_TTL);
        mxb_screen_preview($ctx, $tid, $text, $gen);
        return;
    }
    if ($text !== '' && !empty($d['expired'])) { mxb_say($ctx, "Время ожидания ответа истекло, текст не сохранён.\nВыберите заявку и нажмите «Ответить» снова.", [[mxb_button($ctx, '📋 Мои заявки', 'list', ['arg' => 'all:0'])]]); return; }
    // Свободное сообщение без контекста: номер заявки не угадываем.
    mxb_say($ctx, "Чтобы ответить по заявке, выберите её в списке и нажмите «Ответить».\nТекст этого сообщения в заявку не записан.",
        [[mxb_button($ctx, '📋 Мои заявки', 'list', ['arg' => 'all:0'])], [mxb_button($ctx, '⏳ Ожидают ответа', 'list', ['arg' => 'wait:0'])], [mxb_link_button('Создать заявку на сайте', 'new')]]);
}
function mxb_dialog_reset(array &$ctx): void { if ($ctx['link']) mxb_dialog_set((int)$ctx['link']['id'], 'IDLE'); }

/* ---------- Кнопки ---------- */

function mxb_on_callback(array $data, array &$ctx): void {
    $tok = $data['token'] ?? null;
    $a = is_string($tok) ? one('SELECT * FROM mxb_actions WHERE token_hash=? AND bot_id=? FOR UPDATE', [hash('sha256', $tok), mxb_bot_id()]) : null;
    if (!$a || $a['max_user'] !== $ctx['user']) { mxb_say($ctx, 'Кнопка недействительна.', [[mxb_button($ctx, '☰ Меню', 'menu')]]); return; }
    if ($a['used_at'] !== null && in_array($a['action'], ['send', 'pconfirm', 'unlink_yes'], true)) {
        // Повтор callback: прежний результат, без повторного действия.
        mxb_say($ctx, (string)($a['outcome'] ?? 'Действие уже выполнено.'), [[mxb_button($ctx, '☰ Меню', 'menu')]]); return;
    }
    if ((int)$a['expires_at'] < time()) { mxb_say($ctx, 'Кнопка устарела. Откройте меню заново.', [[mxb_button($ctx, '☰ Меню', 'menu')]]); return; }
    $linkBound = $a['link_id'] !== null;
    if ($linkBound && (!$ctx['link'] || (int)$a['link_id'] !== (int)$ctx['link']['id'])) { mxb_say($ctx, 'Кнопка относится к прежнему подключению.', [[mxb_button($ctx, '☰ Меню', 'menu')]]); return; }
    q('UPDATE mxb_actions SET used_at=COALESCE(used_at,?) WHERE id=?', [time(), (int)$a['id']]);
    $act = $a['action']; $tid = $a['tid'] !== null ? (int)$a['tid'] : null;
    // Действия без привязки
    if ($act === 'pconfirm' || $act === 'pcancel') { mxb_cb_pairing($ctx, $a); return; }
    if ($act === 'newcode') { mxb_cb_newcode($ctx); return; }
    if ($act === 'help') { mxb_screen_help($ctx); return; }
    if (!$ctx['link']) { mxb_screen_unbound($ctx); return; }
    if ($ctx['link']['state'] === 'suspended' && $act !== 'resume') { q("UPDATE mxb_links SET state='active' WHERE id=? AND state='suspended'", [(int)$ctx['link']['id']]); $ctx['link']['state'] = 'active'; }
    switch ($act) {
        case 'menu': mxb_dialog_reset($ctx); mxb_screen_menu($ctx); return;
        case 'resume':
            q("UPDATE mxb_links SET state='active' WHERE id=? AND state='suspended'", [(int)$ctx['link']['id']]);
            mxb_say($ctx, '▶️ Уведомления возобновлены.', [[mxb_button($ctx, '☰ Меню', 'menu')]]); return;
        case 'list':
            [$f, $page] = array_pad(explode(':', (string)$a['arg'], 2), 2, '0');
            mxb_screen_list($ctx, $f === 'wait' ? 'wait' : 'all', max(0, min(200, (int)$page))); return;
        case 'ticket': mxb_screen_ticket($ctx, (int)$tid, (string)$a['arg']); return;
        case 'reply': mxb_cb_reply($ctx, (int)$tid, false); return;
        case 'reply_new': mxb_cb_reply($ctx, (int)$tid, true); return;
        case 'send': mxb_cb_send($ctx, $a); return;
        case 'edit':
            $d = mxb_dialog((int)$ctx['link']['id'], true);
            if ($d['state'] !== 'CONFIRM_REPLY' || (int)$d['gen'] !== (int)$a['gen'] || (int)$d['tid'] !== $tid) { mxb_say($ctx, 'Черновик уже изменён или отменён.', [[mxb_button($ctx, '☰ Меню', 'menu')]]); return; }
            mxb_dialog_set((int)$ctx['link']['id'], 'AWAIT_TEXT', $tid);
            mxb_say($ctx, 'Отправьте новый текст ответа для заявки №'.$tid.' одним сообщением. /cancel — отмена.'); return;
        case 'cancel': mxb_dialog_reset($ctx); mxb_say($ctx, 'Ответ отменён, в заявку ничего не записано.', [[mxb_button($ctx, '☰ Меню', 'menu')]]); return;
        case 'settings': mxb_screen_settings($ctx); return;
        case 'pref':
            $k = (string)$a['arg'];
            if (!array_key_exists($k, MXB_PREFS_DEFAULT) || ($k === 'subj' && !mxb_allow_subj())) { mxb_screen_settings($ctx); return; }
            $p = mxb_prefs($ctx['link']); $p[$k] = $p[$k] ? 0 : 1;
            q('UPDATE mxb_links SET prefs=? WHERE id=?', [json_encode($p), (int)$ctx['link']['id']]); $ctx['link']['prefs'] = json_encode($p);
            mxb_screen_settings($ctx); return;
        case 'unlink':
            mxb_say($ctx, "Отключить MAX от учётной записи?\nУведомления перестанут приходить. Ранее отправленные сообщения останутся в истории чата.",
                [[mxb_button($ctx, 'Да, отключить', 'unlink_yes')], [mxb_button($ctx, 'Нет', 'settings')]]); return;
        case 'unlink_yes':
            mxb_link_revoke((int)$ctx['link']['id'], 'user_max');
            q('INSERT INTO audit(uid,act,detail,ip,t) VALUES(?,?,?,?,?)', [(int)$ctx['link']['uid'], 'MAX: отключение', 'из бота', '', time()]);
            q('UPDATE mxb_actions SET outcome=? WHERE id=?', ['MAX отключён.', (int)$a['id']]);
            $ctx['link'] = null;
            mxb_say($ctx, "MAX отключён. Подключить снова можно в профиле на сайте.", [[mxb_link_button('Открыть профиль', 'prof')]]); return;
    }
    mxb_screen_menu($ctx);
}
function mxb_cb_pairing(array &$ctx, array $a): void {
    $pid = (int)$a['pairing_id'];
    if ($a['action'] === 'pcancel') {
        $p = one('SELECT * FROM mxb_pairings WHERE id=? AND bot_id=? FOR UPDATE', [$pid, mxb_bot_id()]);
        if ($p && $p['max_user'] === $ctx['user']) mxb_pair_close($pid, 'cancelled');
        mxb_say($ctx, 'Подключение отменено.'); return;
    }
    $r = mxb_pair_bot_confirm($ctx, $pid);
    $msg = ['wait_site' => "Подтверждено в MAX.\nТеперь вернитесь на сайт и нажмите «Подтвердить привязку».",
        'done' => '✅ Подключение завершено.', 'expired' => 'Время подключения истекло. Начните заново на сайте.',
        'conflict' => 'Этот MAX уже подключён к другой учётной записи.', 'denied' => 'Подключение отклонено: сеанс на сайте завершён или данные учётной записи изменились. Начните заново.',
        'not_ready' => 'Подключение ещё не готово.', 'gone' => 'Подключение не найдено или уже завершено.'][$r] ?? 'Подключение не выполнено.';
    q('UPDATE mxb_actions SET outcome=? WHERE id=?', [$msg, (int)$a['id']]);
    // При завершении приветствие с меню уже поставлено в очередь mxb_pair_activate().
    mxb_say($ctx, $msg);
}
function mxb_cb_newcode(array &$ctx): void {
    if ($ctx['link']) { mxb_say($ctx, 'MAX уже подключён к учётной записи. Для перепривязки сначала отключите его в настройках.', [[mxb_button($ctx, '⚙️ Настройки', 'settings')]]); return; }
    $code = mxb_pair_issue_code($ctx);
    if ($code === null) { mxb_say($ctx, 'Слишком много запросов кода. Повторите через несколько минут.'); return; }
    mxb_say($ctx, "Код подключения: ".mxb_code_format($code)."\nДействует 5 минут.\n\nВведите его на сайте: Профиль → MAX → «Подключить вручную». Никому не сообщайте этот код. После ввода код нужно будет подтвердить здесь.",
        [[mxb_link_button('Открыть профиль', 'prof')]]);
}

/* ---------- Ответ на заявку ---------- */

/** Заявка клиента, доступная через MAX: только собственная, не объединённая. */
function mxb_ticket_for(array $ctx, int $tid, bool $lock = false): ?array {
    if ($tid <= 0 || empty($ctx['actor'])) return null;
    $t = one('SELECT t.*,u.oid uoid FROM tickets t JOIN users u ON u.id=t.uid WHERE t.id=?'.($lock ? ' FOR UPDATE' : ''), [$tid]);
    if (!$t || (int)$t['uid'] !== (int)$ctx['actor']['id'] || !rc1717_can_ticket($ctx['actor'], $t)) return null;
    return $t;
}
function mxb_cb_reply(array &$ctx, int $tid, bool $force): void {
    $t = mxb_ticket_for($ctx, $tid);
    if (!$t) { mxb_say($ctx, 'Заявка недоступна.', [[mxb_button($ctx, '📋 Мои заявки', 'list', ['arg' => 'all:0'])]]); return; }
    if ($t['mto'] !== null) { mxb_say($ctx, 'Заявка №'.$tid.' объединена с заявкой №'.(int)$t['mto'].'. Ответьте в основной заявке.', [[mxb_button($ctx, 'Открыть №'.(int)$t['mto'], 'ticket', ['tid' => (int)$t['mto']])]]); return; }
    if ($t['st'] === 'resolved') { mxb_say($ctx, 'Заявка №'.$tid." решена. Ответить или возобновить её можно на сайте.", [[mxb_link_button('Открыть заявку', 't-'.$tid)]]); return; }
    $d = mxb_dialog((int)$ctx['link']['id'], true);
    if (!$force && $d['state'] === 'CONFIRM_REPLY' && $d['tid'] && (int)$d['tid'] !== $tid) {
        mxb_say($ctx, 'У вас есть неотправленный ответ к заявке №'.(int)$d['tid'].".\nОтменить его и начать ответ на заявку №$tid? Текст в другую заявку не переносится.",
            [[mxb_button($ctx, 'Да, начать новый', 'reply_new', ['tid' => $tid])], [mxb_button($ctx, 'Вернуться к черновику', 'ticket', ['tid' => (int)$d['tid'], 'arg' => 'draft'])]]);
        return;
    }
    mxb_dialog_set((int)$ctx['link']['id'], 'AWAIT_TEXT', $tid);
    mxb_say($ctx, '✍️ Ответ на заявку №'.$tid."\nНапишите текст одним сообщением. Перед записью в заявку я покажу его для проверки.\n/cancel — отмена.");
}
function mxb_screen_preview(array &$ctx, int $tid, string $text, int $gen): void {
    $show = mxb_clip($text, 3000);
    $note = mb_strlen($text) > 3000 ? "\n\n(Показано начало. В заявку будет записан весь текст: ".mb_strlen($text).' символов.)' : '';
    mxb_say($ctx, "Проверьте ответ для заявки №$tid:\n\n".$show.$note,
        [[mxb_button($ctx, '📨 Отправить в заявку №'.$tid, 'send', ['tid' => $tid, 'gen' => $gen, 'arg' => substr(hash('sha256', $text), 0, 32), 'ttl' => MXB_DRAFT_TTL])],
         [mxb_button($ctx, '✏️ Изменить', 'edit', ['tid' => $tid, 'gen' => $gen, 'ttl' => MXB_DRAFT_TTL]), mxb_button($ctx, 'Отмена', 'cancel', ['tid' => $tid, 'gen' => $gen])]]);
}
function mxb_cb_send(array &$ctx, array $a): void {
    $linkId = (int)$ctx['link']['id']; $tid = (int)$a['tid'];
    $d = mxb_dialog($linkId, true);
    $draft = $d['draft'] !== null ? (string)mxb_open('draft|'.(int)$ctx['link']['id'], (string)$d['draft']) : '';
    if ($d['state'] !== 'CONFIRM_REPLY' || (int)$d['gen'] !== (int)$a['gen'] || (int)$d['tid'] !== $tid || $draft === '' || !hash_equals((string)$a['arg'], substr(hash('sha256', $draft), 0, 32))) {
        mxb_say($ctx, 'Этот черновик уже изменён, отправлен или устарел. Проверьте последнее сообщение бота.', [[mxb_button($ctx, '☰ Меню', 'menu')]]); return;
    }
    if (!mxb_rate('reply|'.$ctx['user'], 5, 60)) { q('UPDATE mxb_actions SET used_at=NULL WHERE id=?', [(int)$a['id']]); mxb_say($ctx, 'Слишком много ответов подряд. Повторите через минуту — черновик сохранён.'); return; }
    $op = hash('sha256', 'mxb-op|'.$a['token_hash']);
    $r = mxb_reply_commit($ctx['actor'], $tid, $draft, $op, $linkId);
    if ($r['ok']) {
        mxb_dialog_set($linkId, 'IDLE');
        $msg = '✅ Ответ записан в заявку №'.$tid.'.';
        q('UPDATE mxb_actions SET outcome=? WHERE id=?', [$msg, (int)$a['id']]);
        mxb_say($ctx, $msg, [[mxb_link_button('Открыть заявку', 't-'.$tid)], [mxb_button($ctx, '📋 Мои заявки', 'list', ['arg' => 'all:0'])]]);
        return;
    }
    $err = ['resolved' => 'Заявка №'.$tid.' уже решена — ответ не записан. Возобновить заявку можно на сайте.', 'merged' => 'Заявка объединена с другой — ответ не записан.',
        'access' => 'Заявка недоступна — ответ не записан.', 'duplicate' => 'Такой же ответ уже записан в заявку в последние 2 минуты.', 'invalid' => 'Текст ответа не подходит — ответ не записан.'][$r['error']] ?? 'Ответ не записан.';
    if ($r['error'] !== 'duplicate') mxb_dialog_set($linkId, 'IDLE');
    q('UPDATE mxb_actions SET outcome=? WHERE id=?', [$err, (int)$a['id']]);
    mxb_say($ctx, $err, [[mxb_link_button('Открыть заявку', 't-'.$tid)], [mxb_button($ctx, '☰ Меню', 'menu')]]);
}
/**
 * Запись ответа клиента из MAX через общий доменный сервис.
 * Порядок блокировок: users → mxb_links → tickets → mxb_ops. Вызывается внутри транзакции worker'а.
 */
function mxb_reply_commit(array $actor, int $tid, string $text, string $opKey, int $linkId): array {
    $done = one('SELECT message_id FROM mxb_ops WHERE op_key=?', [$opKey]);
    if ($done) return ['ok' => true, 'mid' => (int)$done['message_id'], 'replay' => true];
    $u = one('SELECT * FROM users WHERE id=? FOR UPDATE', [(int)$actor['id']]);
    $l = one('SELECT * FROM mxb_links WHERE id=? FOR UPDATE', [$linkId]);
    if (!$u || !$l || $l['state'] !== 'active' || (int)$l['uid'] !== (int)$u['id'] || !hash_equals((string)$l['epoch'], mxb_epoch($u)) || !mxb_actor_ok($u)) return ['ok' => false, 'error' => 'access'];
    $t = one('SELECT t.*,u.oid uoid FROM tickets t JOIN users u ON u.id=t.uid WHERE t.id=? FOR UPDATE', [$tid]);
    if (!$t || (int)$t['uid'] !== (int)$u['id'] || !rc1717_can_ticket($u, $t)) return ['ok' => false, 'error' => 'access'];
    if ($t['mto'] !== null) return ['ok' => false, 'error' => 'merged'];
    if ($t['st'] === 'resolved') return ['ok' => false, 'error' => 'resolved'];
    $x = trim($text);
    if ($x === '' || mb_strlen($x) > MXB_REPLY_LIMIT) return ['ok' => false, 'error' => 'invalid'];
    // Прежняя защита от дубля по тексту (120 с) сохраняется; ledger дополняет её.
    if (one('SELECT id FROM messages WHERE tid=? AND uid=? AND body=? AND t>?', [$tid, (int)$u['id'], $x, time() - 120])) return ['ok' => false, 'error' => 'duplicate'];
    $prev = $GLOBALS['me'] ?? null; $GLOBALS['me'] = $u;
    try {
        $mid = sd1718_client_reply_commit($u, $t, $x, 'max');
        q('INSERT INTO mxb_ops(op_key,uid,tid,message_id,source,created_at) VALUES(?,?,?,?,?,?)', [$opKey, (int)$u['id'], $tid, $mid, 'max', time()]);
        ev_flush();
    } finally { $GLOBALS['me'] = $prev; }
    mxb_log('reply', 'ok', (int)$u['id'], $tid);
    return ['ok' => true, 'mid' => $mid];
}

/* ---------- Экраны ---------- */

function mxb_screen_unbound(array &$ctx): void {
    mxb_say($ctx, "Здравствуйте! Это бот службы технической поддержки IT-клик.\n\nЧтобы получать уведомления и отвечать на свои заявки, подключите аккаунт:\n• на компьютере: сайт → Профиль → MAX → «Подключить MAX» и отсканируйте QR-код;\n• на телефоне: там же нажмите «Открыть в MAX».\n\nЕсли QR не подходит, получите код подключения кнопкой ниже.",
        [[mxb_button($ctx, '🔑 Получить код подключения', 'newcode')], [mxb_link_button('Открыть сайт', 'prof')], [mxb_button($ctx, '❓ Помощь', 'help')]]);
}
function mxb_screen_menu(array &$ctx): void {
    $uid = (int)$ctx['actor']['id'];
    $wait = (int)one("SELECT COUNT(*) n FROM tickets WHERE uid=? AND mto IS NULL AND st='waiting'", [$uid])['n'];
    $open = (int)one("SELECT COUNT(*) n FROM tickets WHERE uid=? AND mto IS NULL AND st<>'resolved'", [$uid])['n'];
    mxb_say($ctx, "☰ Главное меню\nАктивных заявок: $open".($wait ? "\nОжидают вашего ответа: $wait" : ''),
        [[mxb_button($ctx, '📋 Мои заявки', 'list', ['arg' => 'all:0'])], [mxb_button($ctx, '⏳ Ожидают ответа'.($wait ? " ($wait)" : ''), 'list', ['arg' => 'wait:0'])],
         [mxb_link_button('➕ Создать заявку на сайте', 'new')], [mxb_button($ctx, '⚙️ Настройки', 'settings'), mxb_button($ctx, '❓ Помощь', 'help')]]);
}
function mxb_screen_help(array &$ctx): void {
    mxb_say($ctx, "❓ Помощь\n• «Мои заявки» — ваши активные заявки, по 5 на странице.\n• «Ответить» — напишите текст, проверьте и подтвердите отправку.\n• Файлы и новые заявки — на сайте.\n• /menu — меню, /cancel — отменить текущее действие.\n\nНе отправляйте в MAX пароли, ключи и коды доступа.",
        [[mxb_button($ctx, '☰ Меню', 'menu')]]);
}
function mxb_screen_list(array &$ctx, string $filter, int $page): void {
    $uid = (int)$ctx['actor']['id'];
    $where = $filter === 'wait' ? "t.st='waiting'" : "t.st<>'resolved'";
    $total = (int)one("SELECT COUNT(*) n FROM tickets t WHERE t.uid=? AND t.mto IS NULL AND $where", [$uid])['n'];
    $pages = max(1, (int)ceil($total / MXB_PAGE)); $page = min($page, $pages - 1);
    $rows = all("SELECT t.id,t.st,t.is_long_term,t.subj,GREATEST(t.cr,COALESCE((SELECT MAX(m.t) FROM messages m WHERE m.tid=t.id AND m.w<>'n'),0)) la FROM tickets t WHERE t.uid=? AND t.mto IS NULL AND $where ORDER BY la DESC,t.id DESC LIMIT ".MXB_PAGE.' OFFSET '.($page * MXB_PAGE), [$uid]);
    if (!$rows) {
        mxb_say($ctx, $filter === 'wait' ? 'Нет заявок, ожидающих вашего ответа.' : 'У вас нет активных заявок.', [[mxb_link_button('➕ Создать заявку на сайте', 'new')], [mxb_button($ctx, '☰ Меню', 'menu')]]);
        return;
    }
    $subj = !empty(mxb_prefs($ctx['link'])['subj']);
    $lines = [($filter === 'wait' ? '⏳ Ожидают вашего ответа' : '📋 Мои заявки').($pages > 1 ? ' · стр. '.($page + 1).'/'.$pages : '')];
    $btn = [];
    foreach ($rows as $r) {
        $lines[] = '№'.(int)$r['id'].' · '.(STN[$r['st']] ?? '—').((int)$r['is_long_term'] ? ' · длительная' : '').' · '.date('d.m H:i', (int)$r['la']).($subj ? "\n   ".mxb_clip(preg_replace('/\s+/u', ' ', (string)$r['subj']) ?? '', 60) : '');
        $btn[] = [mxb_button($ctx, '№'.(int)$r['id'].' · '.(STN[$r['st']] ?? '—'), 'ticket', ['tid' => (int)$r['id']])];
    }
    $nav = [];
    if ($page > 0) $nav[] = mxb_button($ctx, '◀️ Назад', 'list', ['arg' => $filter.':'.($page - 1)]);
    if ($page + 1 < $pages) $nav[] = mxb_button($ctx, 'Далее ▶️', 'list', ['arg' => $filter.':'.($page + 1)]);
    if ($nav) $btn[] = $nav;
    $btn[] = [mxb_button($ctx, '☰ Меню', 'menu')];
    mxb_say($ctx, implode("\n", $lines), $btn);
}
function mxb_screen_ticket(array &$ctx, int $tid, string $arg = ''): void {
    $t = mxb_ticket_for($ctx, $tid);
    if (!$t) { mxb_say($ctx, 'Заявка недоступна.', [[mxb_button($ctx, '📋 Мои заявки', 'list', ['arg' => 'all:0'])]]); return; }
    if ($arg === 'draft') {
        $d = mxb_dialog((int)$ctx['link']['id'], true);
        if ($d['state'] === 'CONFIRM_REPLY' && (int)$d['tid'] === $tid && $d['draft'] !== null) { $text = (string)mxb_open('draft|'.(int)$ctx['link']['id'], (string)$d['draft']); $gen = mxb_dialog_set((int)$ctx['link']['id'], 'CONFIRM_REPLY', $tid, $text, max(60, (int)$d['expires_at'] - time())); mxb_screen_preview($ctx, $tid, $text, $gen); return; }
    }
    $la = (int)(one("SELECT MAX(t) m FROM messages WHERE tid=? AND w<>'n'", [$tid])['m'] ?? 0) ?: (int)$t['cr'];
    $lines = ['Заявка №'.$tid, 'Статус: '.(STN[$t['st']] ?? '—').((int)$t['is_long_term'] ? ' (длительная)' : ''), 'Последняя активность: '.date('d.m.Y H:i', $la)];
    if (!empty(mxb_prefs($ctx['link'])['subj'])) $lines[] = 'Тема: '.mxb_clip(preg_replace('/\s+/u', ' ', (string)$t['subj']) ?? '', 200);
    if ($t['mto'] !== null) $lines[] = 'Объединена с заявкой №'.(int)$t['mto'];
    if ($t['st'] === 'waiting') $lines[] = 'Специалист ждёт вашего ответа.';
    $rows = [];
    if ($t['st'] !== 'resolved' && $t['mto'] === null) $rows[] = [mxb_button($ctx, '✍️ Ответить', 'reply', ['tid' => $tid])];
    $rows[] = [mxb_link_button('Открыть на сайте', 't-'.$tid)];
    $rows[] = [mxb_button($ctx, '📋 К списку', 'list', ['arg' => 'all:0']), mxb_button($ctx, '☰ Меню', 'menu')];
    mxb_say($ctx, implode("\n", $lines), $rows);
}
function mxb_screen_settings(array &$ctx): void {
    $p = mxb_prefs($ctx['link']);
    $label = ['reply' => 'Ответ специалиста', 'wait' => 'Ждём вашего ответа', 'status' => 'Изменение статуса', 'solved' => 'Заявка решена', 'subj' => 'Показывать тему заявки'];
    $rows = [];
    foreach ($label as $k => $l) { if ($k === 'subj' && !mxb_allow_subj()) continue; $rows[] = [mxb_button($ctx, ($p[$k] ? '✅ ' : '⬜ ').$l, 'pref', ['arg' => $k])]; }
    $rows[] = [mxb_button($ctx, '🔌 Отключить MAX', 'unlink')];
    $rows[] = [mxb_button($ctx, '☰ Меню', 'menu')];
    mxb_say($ctx, "⚙️ Уведомления в MAX\nНажмите, чтобы включить или выключить. Почтовые уведомления настраиваются на сайте и не меняются.", $rows);
}
