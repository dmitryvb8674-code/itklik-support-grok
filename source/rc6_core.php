<?php
const RC65_APP_VERSION = '1.7.18-rc1';
function d171_stored_name($name): bool {return is_string($name)&&preg_match('/^(?:[a-f0-9]{24}|[a-f0-9]{32})\.dat$/D',$name)===1;}
function rc1717_can_ticket(?array $user,array $ticket): bool {
    if(!$user||($user['status']??null)!=='on'||(int)($user['id']??0)<=0||(int)($ticket['uid']??0)<=0)return false;
    if(in_array($user['role']??null,['a','o'],true))return true;
    if(($user['role']??null)!=='c')return false;
    return (int)$ticket['uid']===(int)$user['id']||(!empty($user['shared'])&&(int)($user['oid']??0)>0&&(int)($ticket['uoid']??0)===(int)$user['oid']);
}
function rc1717_open_attachment(string $dir,$stored,$expectedSize): ?array {
    $size=filter_var($expectedSize,FILTER_VALIDATE_INT,['options'=>['min_range'=>0]]);
    if($size===false||!d171_stored_name($stored)||is_link($dir)||!is_dir($dir))return null;
    $path=$dir.'/'.$stored;clearstatcache(true,$path);
    if(is_link($path)||!is_file($path)||!is_readable($path))return null;
    $fp=@fopen($path,'rb');if($fp===false)return null;
    $fs=fstat($fp);clearstatcache(true,$path);$ls=@lstat($path);
    if(!$fs||!$ls||($fs['mode']&0170000)!==0100000||($ls['mode']&0170000)!==0100000||$fs['dev']!==$ls['dev']||$fs['ino']!==$ls['ino']||$fs['size']!==$size||$ls['size']!==$size){fclose($fp);return null;}
    return ['stream'=>$fp,'size'=>$size];
}
// RC6: pure validation and operational telemetry. No direct web entry point.
function rc1717_session_valid(array $session,?array $user,?array $row): bool {
    return $user!==null&&$row!==null&&isset($session['uid'],$session['sv'],$user['id'],$user['sv'],$user['role'],$user['status'],$row['id'])
        &&(int)$session['uid']>0&&(int)$session['uid']===(int)$user['id']&&(int)$session['sv']===(int)$user['sv']
        &&$user['status']==='on'&&in_array($user['role'],['a','o','c'],true);
}
function rc1717_clear_pending_auth(array &$session): void {
    unset($session['pre'],$session['pre_t'],$session['pre_sv'],$session['totp_new'],$session['totp_new_uid'],$session['totp_new_sv'],$session['totp_new_t']);
}
function rc1717_pending_login_id(array $session,int $now): int {
    if(!empty($session['uid'])||!isset($session['pre'],$session['pre_t'],$session['pre_sv']))return 0;
    $at=(int)$session['pre_t'];$id=(int)$session['pre'];
    return $id>0&&$at>0&&$at<=$now&&$now-$at<300?$id:0;
}
function rc1717_pending_totp(array $session,array $user,int $now): string {
    if(!isset($session['totp_new'],$session['totp_new_uid'],$session['totp_new_sv'],$session['totp_new_t'],$user['id'],$user['sv']))return '';
    $at=(int)$session['totp_new_t'];$secret=$session['totp_new'];
    return (int)$session['totp_new_uid']===(int)$user['id']&&(int)$session['totp_new_sv']===(int)$user['sv']&&$at>0&&$at<=$now&&$now-$at<600&&is_string($secret)?$secret:'';
}
function rc1717_cron_lock_state($value): string {
    if($value===1||$value==='1')return 'acquired';
    if($value===0||$value==='0')return 'busy';
    return 'error';
}
function rc1717_queue_reminder(int $id,int $now): bool {
    $pdo=db();$pdo->beginTransaction();
    try{
        $r=one('SELECT r.id,r.tid,u.email,u.name,t.subj FROM rem r JOIN users u ON u.id=r.uid JOIN tickets t ON t.id=r.tid WHERE r.id=? AND r.at<=? AND r.sent=0 AND u.status="on" FOR UPDATE',[$id,$now]);
        if(!$r){$pdo->commit();return false;}
        notify('remind',$r['email'],['id'=>$r['tid'],'subject'=>$r['subj'],'name'=>$r['name'],'client'=>'','text'=>'','link'=>link_t($r['tid'])],(int)$r['tid']);
        if(q('UPDATE rem SET sent=1 WHERE id=? AND sent=0',[$id])->rowCount()!==1)throw new RuntimeException('Reminder state changed');
        $pdo->commit();return true;
    }catch(Throwable $e){if($pdo->inTransaction())$pdo->rollBack();throw $e;}
}
function rc1717_cron_ticket_tx(int $id,callable $work): int {
    global $EVQ;$pdo=db();$pdo->beginTransaction();$old=$EVQ;$EVQ=[];
    try{
        $t=one('SELECT * FROM tickets WHERE id=? FOR UPDATE',[$id]);
        $result=0;
        if($t&&empty($t['mto'])&&empty($t['is_long_term'])){$result=$work($t)?1:0;ev_flush();}
        $pdo->commit();return $result;
    }catch(Throwable $e){if($pdo->inTransaction())$pdo->rollBack();throw $e;}
    finally{$EVQ=$old;}
}
function rc1717_cron_event_once(string $rule,int $tid,string $detail,string $key): bool {
    if(!db()->inTransaction())throw new RuntimeException('Automatic event requires transaction');
    if(one('SELECT id FROM auto_log WHERE rule=? AND tid=? AND k=? LIMIT 1',[$rule,$tid,$key]))return false;
    return alog($rule,$tid,$detail,$key);
}
function rc6_number_query(string $s): string {
    $s=trim($s);return preg_match('/^(?:#|№)\s*([0-9]+)$/uD',$s,$m)?$m[1]:$s;
}
function rc6_event(string $component,string $state,int $ms=0): void {
    if(!in_array($component,['cron','imap','smtp','ai','backup','backup_rotation'],true)||!in_array($state,['running','ok','error','disabled'],true))return;
    try { $now=time();setcfg('rc6_'.$component.'_state',$state);setcfg('rc6_'.$component.'_at',(string)$now);setcfg('rc6_'.$component.'_ms',(string)max(0,$ms));if($state==='ok'||$state==='error')setcfg('rc6_'.$component.'_'.$state,(string)$now); } catch(Throwable $e){error_log('ITK RC6 telemetry unavailable: '.$component);}
}
function rc6_event_data(string $component): array {
    return ['state'=>cfg('rc6_'.$component.'_state','unknown'),'at'=>(int)cfg('rc6_'.$component.'_at','0'),'ok'=>(int)cfg('rc6_'.$component.'_ok','0'),'error'=>(int)cfg('rc6_'.$component.'_error','0'),'ms'=>(int)cfg('rc6_'.$component.'_ms','0')];
}
function rc6_elapsed(float $start): int {return max(0,(int)round((microtime(true)-$start)*1000));}
// DEV2: calendar boundaries and redacted health summaries.
function rc1717_org_window(DateTimeImmutable $day,string $filter): ?array {
    if($filter==='today')return [$day->getTimestamp(),$day->modify('+1 day')->getTimestamp()];
    if($filter==='tomorrow')return [$day->modify('+1 day')->getTimestamp(),$day->modify('+2 days')->getTimestamp()];
    if($filter==='week')return [$day->getTimestamp(),$day->modify('+7 days')->getTimestamp()];
    return null;
}
function rc1717_health_counts(array $rows,array $allowed): array {
    $out=array_fill_keys($allowed,0);$out['other']=0;
    foreach($rows as $row){$key=$row['state']??null;$n=max(0,(int)($row['n']??0));if(is_string($key)&&in_array($key,$allowed,true))$out[$key]+=$n;else $out['other']+=$n;}
    return $out;
}
function rc1717_health_state(bool $configured,?array $last,array $counts,int $now): string {
    if(!$configured)return 'unconfigured';
    if(!$last||empty($last['at']))return 'unchecked';
    if(!empty($last['error'])||!empty($last['errors'])||!empty($last['failed']))return 'error';
    if(!empty($last['unknown'])||!empty($counts['unknown'])||!empty($counts['other'])||$now-(int)$last['at']>1200||(int)$last['at']>$now)return 'warning';
    return 'ok';
}
function rc1717_health_extra(): array {
    $now=time();$result=['max'=>['state'=>'unchecked','at'=>0,'counts'=>null],'organizer'=>null,'protected_backups'=>null];
    try{
        $cfg=mx64_config();$configured=!empty($cfg['enabled'])&&mx64_get('mx64_token')!=='';
        $counts=rc1717_health_counts(all("SELECT JSON_UNQUOTE(JSON_EXTRACT(IF(JSON_VALID(v),v,'{}'),'$.status')) state,COUNT(*) n FROM settings WHERE LEFT(k,6)='mx64e_' GROUP BY state"),['sent','retry','sending','unknown','error']);
        $last=json_decode(mx64_get('mx64_last','{}'),true);$last=is_array($last)?$last:null;
        $result['max']=['state'=>rc1717_health_state($configured,$last,$counts,$now),'at'=>(int)($last['at']??0),'counts'=>$counts];
    }catch(Throwable $e){error_log('ITK DEV2 MAX diagnostics unavailable');}
    try{$result['organizer']=rc1717_health_counts(all('SELECT status state,COUNT(*) n FROM org1716_outbox GROUP BY status'),['queued','sending','sent','failed','unknown','cancelled']);}catch(Throwable $e){error_log('ITK DEV2 organizer diagnostics unavailable');}
    try{if(rc6_private_dir(false)!==null){$files=rc6_backup_files();$size=0;$latest=0;foreach($files as $f){$b=@filesize($f);$t=@filemtime($f);if($b===false||$t===false)throw new RuntimeException('Backup metadata unavailable');$size+=$b;$latest=max($latest,$t);}$result['protected_backups']=['count'=>count($files),'bytes'=>$size,'latest'=>$latest];}}catch(Throwable $e){error_log('ITK DEV2 backup diagnostics unavailable');}
    return $result;
}
function rc6_health_data(): array {
    $jobs=[];foreach(['cron','imap','smtp','ai','backup','backup_rotation'] as $k)$jobs[$k]=rc6_event_data($k);
    $r=one('SELECT MIN(t) oldest, MIN(next_at) next_at, MAX(tries) max_tries FROM mail_log WHERE st="queued"');
    $d=@disk_free_space(__DIR__);$total=@disk_total_space(__DIR__);
    return ['checked_at'=>time(),'jobs'=>$jobs,'queue_oldest'=>(int)($r['oldest']??0),'queue_next'=>(int)($r['next_at']??0),'queue_tries'=>(int)($r['max_tries']??0),'disk_free'=>$d===false?null:$d,'disk_total'=>$total===false?null:$total,'extensions'=>array_combine(['pdo_mysql','curl','zip','imap','openssl','mbstring'],array_map('extension_loaded',['pdo_mysql','curl','zip','imap','openssl','mbstring'])),'backup_private_ready'=>rc6_private_dir(false)!==null];
}
// An administrator must explicitly provision a private directory, outside the web root.
function rc6_private_dir(bool $required=true): ?string {
    global $C;$p=$C['rc6_private_dir']??'';$real=is_string($p)&&$p!==''?realpath($p):false;
    $root=realpath(__DIR__);$doc=PHP_SAPI==='cli'?$root:(realpath(($_SERVER['DOCUMENT_ROOT']??'')?:__DIR__)?:$root);
    $valid=$real&&$root&&is_dir($real)&&is_writable($real)&&$real!==$root&&$real!==$doc&&!str_starts_with($real,$root.DIRECTORY_SEPARATOR)&&!str_starts_with($real,$doc.DIRECTORY_SEPARATOR)&&!str_starts_with($root,$real.DIRECTORY_SEPARATOR)&&!str_starts_with($doc,$real.DIRECTORY_SEPARATOR)&&((fileperms($real)&0077)===0);
    if($valid){if(is_link($p))$valid=false;for($r=$root;$r!==dirname($r);$r=dirname($r))if(basename($r)==='domains'&&($real===$r||str_starts_with($real,$r.'/')))$valid=false;}
    if(!$valid){if($required)throw new RuntimeException('Настройте отдельный закрытый каталог rc6_private_dir (0700) вне web-root.');return null;}return $real;
}
function rc1717_backup_catalog(array $tables,array $engines): array {
    $names=[];$engineNames=[];
    foreach($tables as $row){
        $v=array_values($row);$name=$v[0]??null;
        if(($v[1]??null)!=='BASE TABLE'||!is_string($name)||!preg_match('/^[A-Za-z0-9_]+$/D',$name)||isset($names[$name]))throw new RuntimeException('Недопустимый каталог таблиц резервной копии.');
        $names[$name]=true;
    }
    foreach(['ai_usage','announcements','attempts','audit','auto_log','cats','drafts','files','hist','incidents','kb','links','mail_log','messages','orgs','rem','sessions','settings','st_log','tickets','tpl','tseen','ttypes','users','ticket_stages','org1716_prefs','org1716_categories','org1716_series','org1716_tasks','org1716_outbox','org1716_history'] as $required){
        if(!isset($names[$required]))throw new RuntimeException('Отсутствует обязательная таблица: '.$required);
    }
    foreach($engines as $row){
        $name=$row['TABLE_NAME']??null;
        if(!is_string($name)||!isset($names[$name])||isset($engineNames[$name])||strcasecmp((string)($row['ENGINE']??''),'InnoDB')!==0)throw new RuntimeException('Для согласованного SQL-снимка требуется полный каталог таблиц InnoDB.');
        $engineNames[$name]=true;
    }
    if(count($names)!==count($engineNames))throw new RuntimeException('Каталог таблиц изменился или неполон.');
    $result=array_keys($names);sort($result,SORT_STRING);return $result;
}
function rc1717_backup_verify_manifest(array $expected,array $actual): void {
    if(!isset($expected['database.sql'],$expected['RESTORE.txt'])||count($expected)!==count($actual))throw new RuntimeException('Неполный или неожиданный состав резервной копии.');
    foreach($expected as $name=>$hash){
        if(!is_string($name)||!is_string($hash)||!preg_match('/^[a-f0-9]{64}$/D',$hash)||!is_string($actual[$name]??null)||!hash_equals($hash,$actual[$name]))throw new RuntimeException('Контрольная сумма элемента резервной копии не совпадает.');
    }
}
function rc6_backup_key(): string {global $C;$k=$C['rc6_backup_key']??'';if(!is_string($k)||!preg_match('/^[a-fA-F0-9]{64}$/D',$k))throw new RuntimeException('Не задан отдельный 256-битный ключ резервирования.');return $k;}
function rc6_backup_files(): array { $p=rc6_private_dir(false);if(!$p)return [];return array_values(array_filter(glob($p.'/rc6-backup-*.zip')?:[],fn($f)=>!is_link($f)&&is_file($f)&&preg_match('/^rc6-backup-\d{8}-\d{6}-[a-f0-9]{8}\.zip$/D',basename($f)))); }
const RC1718_APP_FILES=['max_bot.php','max_dialog.php','max_webhook.php','max_bot_schema.sql'];
function rc1717_backup_application_manifest(string $root): array {
    $required=['config.php','api.php','index.html','inc.php','cron.php','max_notify.php','rc6_core.php','rc65_guard.php','rc65_update.php','email_layout.php','analytics.php','ticket_intake.php','ai_gateway.php'];
    // 1.7.18: после установки «Диалога» обязательны все его файлы (всё или ничего).
    clearstatcache(true,$root.'/max_bot.php');if(file_exists($root.'/max_bot.php')||is_link($root.'/max_bot.php'))$required=array_merge($required,RC1718_APP_FILES);
    if(is_file($root.'/appearance_1720.php')||is_link($root.'/appearance_1720.php')||str_contains((string)@file_get_contents($root.'/api.php'),"require_once __DIR__.'/appearance_1720.php'"))$required[]='appearance_1720.php';
    $manifest=[];
    foreach($required as $name){
        $path=$root.'/'.$name;clearstatcache(true,$path);
        if(is_link($path)||!is_file($path)||!is_readable($path)||($hash=hash_file('sha256',$path))===false)throw new RuntimeException('Обязательный файл резервной копии недоступен: '.$name);
        $manifest['application/'.$name]=$hash;
    }
    return $manifest;
}
function rc1717_backup_application_verify(array $expected,array $actual): void {
    $count=count($expected)-(isset($expected['application/appearance_1720.php'])?1:0);
    if($count!==13&&$count!==13+count(RC1718_APP_FILES))throw new RuntimeException('Неполный перечень файлов резервной копии.');
    foreach($expected as $name=>$hash){
        if(!is_string($actual[$name]??null)||!hash_equals($hash,$actual[$name]))throw new RuntimeException('Отсутствует или изменён файл резервной копии: '.$name);
    }
}
function rc1717_backup_workspace(string $private): string {
    $path=$private.'/itk1717-work-'.bin2hex(random_bytes(16));
    if(!mkdir($path,0700))throw new RuntimeException('Не удалось создать закрытый каталог резервирования.');
    return $path;
}
function rc1717_backup_workspace_remove(string $private,string $path,?int $cutoff=null): bool {
    clearstatcache(true,$path);
    if(dirname($path)!==$private||!preg_match('/^itk1717-work-[a-f0-9]{32}$/D',basename($path))||is_link($private)||is_link($path))return false;
    $root=@lstat($private);$dir=@lstat($path);
    if(!$root||!$dir||($root['mode']&0170000)!==0040000||($root['mode']&0077)!==0||($dir['mode']&0170000)!==0040000||($dir['mode']&0077)!==0||$dir['uid']!==$root['uid']||($cutoff!==null&&$dir['mtime']>$cutoff))return false;
    $names=@scandir($path);if($names===false)return false;$files=[];
    foreach($names as $name){
        if($name==='.'||$name==='..')continue;
        $file=$path.'/'.$name;clearstatcache(true,$file);$st=@lstat($file);
        if(!$st||($st['mode']&0170000)!==0100000||($st['mode']&0077)!==0||$st['uid']!==$dir['uid']||$st['nlink']!==1||($cutoff!==null&&$st['mtime']>$cutoff))return false;
        $files[$file]=$st;
    }
    foreach($files as $file=>$before){clearstatcache(true,$file);$st=@lstat($file);if(!$st||$st['ino']!==$before['ino']||$st['dev']!==$before['dev']||$st['nlink']!==1||!@unlink($file))return false;}
    return @rmdir($path);
}
// Caller holds both exclusive application guard and database backup lock.
function rc1717_backup_workspace_sweep(string $private,int $now): array {
    $removed=0;$skipped=0;
    foreach(glob($private.'/itk1717-work-*',GLOB_NOSORT)?:[] as $path){
        if(rc1717_backup_workspace_remove($private,$path,$now-86400))$removed++;else $skipped++;
    }
    return ['removed'=>$removed,'skipped'=>$skipped];
}
// Protected snapshots only; intermediate files remain in a private workspace.
function rc6_secure_backup(): array {
    $start=microtime(true);$tmp=null;$dest=null;$z=null;$verify=null;$locked=false;$work=null;$dir=null;$mask=umask(0077);
    $lock='itk_rc6_backup_'.substr(hash('sha256',(string)one('SELECT DATABASE() n')['n']),0,24);
    try {
        if((int)(one('SELECT GET_LOCK(?,0) n',[$lock])['n']??0)!==1)throw new RuntimeException('Резервирование уже выполняется.');$locked=true;
        if(empty($GLOBALS['rc65_exclusive'])||!is_resource($GLOBALS['rc65_guard']??null))throw new RuntimeException('Требуется исключительная блокировка резервирования.');
        rc6_event('backup','running');$dir=rc6_private_dir();$key=rc6_backup_key();
        if(!class_exists('ZipArchive')||!method_exists('ZipArchive','setEncryptionName')||!defined('ZipArchive::EM_AES_256'))throw new RuntimeException('Не поддерживается AES-256 в PHP ZipArchive.');
        $sweep=rc1717_backup_workspace_sweep($dir,time());if($sweep['skipped'])error_log('ITK backup workspaces retained: '.$sweep['skipped']);$work=rc1717_backup_workspace($dir);
        $expectedApp=rc1717_backup_application_manifest(__DIR__);$sourceManifest=[];$tmp=make_backup($sourceManifest,$work);$expectedManifest=$sourceManifest+$expectedApp;$z=new ZipArchive;if($z->open($tmp)!==true)throw new RuntimeException('Не удалось открыть копию.');
        // Explicit allowlist excludes diagnostics, previous packages and user uploads already in database backup.
        foreach(['config.php','index.html','api.php','inc.php','cron.php','analytics.php','email_layout.php','ticket_intake.php','ai_gateway.php','rc6_core.php','max_notify.php','rc65_guard.php','rc65_update.php','max_bot.php','max_dialog.php','max_webhook.php','max_bot_schema.sql','appearance_1720.php','favicon.ico','favicon.svg','apple-touch-icon.png','metrika-public.html','schema.sql','.htaccess','.user.ini'] as $name){
            $path=__DIR__.'/'.$name;$entry='application/'.$name;
            if(is_link($path))throw new RuntimeException('Недопустимая ссылка в файлах приложения.');
            if(is_file($path)){
                if(!isset($expectedManifest[$entry])){$hash=hash_file('sha256',$path);if($hash===false)throw new RuntimeException('Не удалось вычислить контрольную сумму файла приложения.');$expectedManifest[$entry]=$hash;}
                if(!$z->addFile($path,$entry))throw new RuntimeException('Не удалось добавить файл приложения.');
            }
        }
        $restoreText="RC6. Восстановить SQL и файлы в отдельном контуре; ключ хранить отдельно.\n";
        if(!$z->addFromString('RC6.txt',$restoreText))throw new RuntimeException('Не удалось добавить инструкцию восстановления.');
        $expectedManifest['RC6.txt']=hash('sha256',$restoreText);
        for($i=0;$i<$z->numFiles;$i++){ $name=$z->getNameIndex($i);if(!$z->setEncryptionName($name,ZipArchive::EM_AES_256,$key))throw new RuntimeException('Не удалось зашифровать элемент.'); }
        if(!$z->close())throw new RuntimeException('Ошибка сохранения архива.');$z=null;
        $verify=new ZipArchive;if($verify->open($tmp,ZipArchive::CHECKCONS)!==true||!$verify->setPassword($key))throw new RuntimeException('Не пройдена проверка архива.');
        if($verify->locateName('database.sql')===false||$verify->locateName('application/config.php')===false)throw new RuntimeException('Неполный архив.');
        $actualManifest=[];$seen=[];
        for($i=0;$i<$verify->numFiles;$i++){
            $stat=$verify->statIndex($i);$name=$stat['name']??null;$size=$stat['size']??null;
            if(!is_string($name)||isset($seen[$name])||!is_int($size)||$size<0||($stat['encryption_method']??null)!==ZipArchive::EM_AES_256)throw new RuntimeException('Недопустимый или незашифрованный элемент.');
            $seen[$name]=true;$stream=$verify->getStream($name);if(!$stream)throw new RuntimeException('Невозможно прочитать элемент.');$n=0;
            $ctx=hash_init('sha256');
            try{while(!feof($stream)){$chunk=fread($stream,65536);if($chunk===false||($chunk===''&&!feof($stream)))throw new RuntimeException('Ошибка чтения архива.');$n+=strlen($chunk);if($n>$size)throw new RuntimeException('Размер элемента не совпадает.');hash_update($ctx,$chunk);}}finally{fclose($stream);}
            if($n!==$size)throw new RuntimeException('Неполное чтение архива.');
            $actualManifest[$name]=hash_final($ctx);
        }
        rc1717_backup_verify_manifest($expectedManifest,$actualManifest);
        $verify->close();$verify=null;
        $name='rc6-backup-'.gmdate('Ymd-His').'-'.bin2hex(random_bytes(4)).'.zip';$dest=$dir.'/'.$name;
        $sha=hash_file('sha256',$tmp);if($sha===false||!chmod($tmp,0600)||file_exists($dest)||is_link($dest)||!rename($tmp,$dest))throw new RuntimeException('Ошибка защищённой публикации копии.');
        rc6_event('backup','ok',rc6_elapsed($start));rc1711_mark_backup($dest,['sha256'=>$sha],$GLOBALS['rc1711_backup_origin']??'manual');rc1711_backup_log('created',$name);$rotation=true;try{rc178_rotate_backups($dest);}catch(Throwable $e){$rotation=false;error_log('ITK backup rotation failed: '.get_class($e));rc6_event('backup_rotation','error');}return ['name'=>$name,'size'=>filesize($dest),'sha256'=>$sha,'t'=>time(),'rotation_ok'=>$rotation];
    }catch(Throwable $e){if($locked)rc6_event('backup','error',rc6_elapsed($start));throw $e;}
    finally{try{if($z instanceof ZipArchive)@$z->close();if($verify instanceof ZipArchive)@$verify->close();if($work&&$dir&&!rc1717_backup_workspace_remove($dir,$work))error_log('ITK backup workspace cleanup deferred');if($locked)one('SELECT RELEASE_LOCK(?) n',[$lock]);}finally{umask($mask);}}
}
function rc6_auto_backup_due(): bool { $days=(int)cfg('bk_days','0');if($days<1)return false;$files=rc6_backup_files();sort($files);$last=$files?filemtime(end($files)):0;return !$last||time()-$last>=$days*86400-3600; }
function rc6_auto_backup(): void {
    if(!rc6_auto_backup_due())return;
    rc6_secure_backup();
}
function rc6_ai_analysis(string $raw,array $cats,array $types,array $sources): array {
    $o=itk_ai_json_object($raw);$valid=is_array($o)&&is_string($o['text']??null)&&trim($o['text'])!=='';
    $o=$valid?$o:[];$cat=null;$type=null;$priority=null;
    foreach($cats as $c)if(is_int($o['category_id']??null)&&(int)$c['id']===$o['category_id']){$cat=$c;break;}
    foreach($types as $t)if(is_int($o['type_id']??null)&&(int)$t['id']===$o['type_id']&&$cat&&$t['cat']===$cat['name']){$type=$t;break;}
    if(in_array($o['priority']??null,['high','normal','low'],true))$priority=$o['priority'];
    $certainty=in_array($o['certainty']??null,['low','medium','high'],true)?$o['certainty']:'low';$reasons=[];foreach(['category','type','priority'] as $k)$reasons[$k]=is_string($o['reasons'][$k]??null)?mb_substr($o['reasons'][$k],0,500):'Недостаточно данных';
    return ['text'=>$valid?$o['text']:$raw,'classification'=>['schema_version'=>1,'category_id'=>$cat?(int)$cat['id']:null,'category'=>$cat['name']??null,'type_id'=>$type?(int)$type['id']:null,'type'=>$type['name']??null,'priority'=>$priority,'certainty'=>$certainty,'reasons'=>$reasons,'structured'=>$valid],'sources'=>$sources];
}
// Only an offline public key provisioned by the operator is trusted. This stage validates; never installs.
function rc6_release_allowed_path(string $p): bool {return in_array($p,['index.html','api.php','inc.php','cron.php','analytics.php','email_layout.php','ticket_intake.php','ai_gateway.php','rc6_core.php','max_notify.php'],true);}
function rc6_release_manifest(string $json,string $signature,string $publicKey,string $current='1.7.18-rc1'): array {
    if(strlen($json)>131072||strlen($signature)>16384||openssl_verify($json,$signature,$publicKey,OPENSSL_ALGO_SHA256)!==1)throw new RuntimeException('Подпись манифеста не подтверждена.');
    $m=json_decode($json,true,32,JSON_THROW_ON_ERROR);
    if(!is_array($m)||($m['product']??null)!=='IT-Klik.Podderzhka'||!is_array($m['from']??null)||!in_array($current,$m['from'],true)||!is_string($m['version']??null)||!preg_match('/^1\.[0-9]+\.[0-9]+(?:-rc[0-9]+(?:\.[0-9]+)?)?$/D',$m['version'])||!version_compare($m['version'],$current,'>'))throw new RuntimeException('Несовместимый продукт или версия.');
    if(!is_string($m['php_min']??null)||!preg_match('/^[0-9]+\.[0-9]+(?:\.[0-9]+)?$/D',$m['php_min'])||version_compare(PHP_VERSION,$m['php_min'],'<'))throw new RuntimeException('Несовместимая версия PHP.');
    if(!is_array($m['files']??null)||!count($m['files'])||count($m['files'])>10||!empty($m['migrations']))throw new RuntimeException('Недопустимый список файлов или миграций.');
    foreach($m['files'] as $p=>$h)if(!is_string($p)||!rc6_release_allowed_path($p)||!is_string($h)||!preg_match('/^[a-f0-9]{64}$/D',$h))throw new RuntimeException('Недопустимый файл манифеста.');
    return $m;
}
function rc6_release_check(string $path): array {
    global $C;if(!class_exists('ZipArchive'))throw new RuntimeException('PHP ZipArchive недоступен.');
    $key=$C['rc6_release_public_key']??'';if(!is_string($key)||!openssl_pkey_get_public($key))throw new RuntimeException('Доверенный открытый ключ издателя не настроен.');
    if(filesize($path)>20*1048576)throw new RuntimeException('Архив слишком велик.');$z=new ZipArchive;if($z->open($path,ZipArchive::CHECKCONS)!==true)throw new RuntimeException('Некорректный ZIP.');
    try{$seen=[];$total=0;if($z->numFiles>12)throw new RuntimeException('Слишком много элементов.');
        for($i=0;$i<$z->numFiles;$i++){$s=$z->statIndex($i);$n=$s['name'];$size=(int)$s['size'];$total+=$size;if(isset($seen[$n])||($n!=='manifest.json'&&$n!=='manifest.sig'&&!rc6_release_allowed_path($n))||$size>10*1048576||$total>30*1048576||!$z->getExternalAttributesIndex($i,$ops,$attr)||(($attr>>16)&0170000)===0120000||($s['encryption_method']??0)!==0)throw new RuntimeException('Опасный или неподдерживаемый элемент ZIP.');$seen[$n]=true;}
        if(!isset($seen['manifest.json'],$seen['manifest.sig']))throw new RuntimeException('Нет подписанного манифеста.');
        $m=rc6_release_manifest((string)$z->getFromName('manifest.json',131073),(string)$z->getFromName('manifest.sig',16385),$key);
        if(count($seen)!==count($m['files'])+2)throw new RuntimeException('Состав ZIP отличается от манифеста.');
        foreach($m['files'] as $p=>$hash){if(!isset($seen[$p]))throw new RuntimeException('Файл отсутствует.');$fp=$z->getStream($p);if(!$fp)throw new RuntimeException('Ошибка чтения ZIP.');$ctx=hash_init('sha256');try{if(hash_update_stream($ctx,$fp)!==(int)$z->statName($p)['size'])throw new RuntimeException('Неполное чтение файла.');}finally{fclose($fp);}if(!hash_equals($hash,hash_final($ctx)))throw new RuntimeException('Контрольная сумма не совпадает.');}
        return ['version'=>$m['version'],'files'=>array_keys($m['files']),'install_available'=>false,'notice'=>'Подпись и файлы проверены. Автоматическая установка и миграции не включены в эту тестовую сборку.'];
    }finally{$z->close();}
}

// RC6.7: destructive administration. No schema migration. Preview and application share the same plan.
function rc67_ids($ids): array {
 if(!is_array($ids)||count($ids)<1||count($ids)>100)throw new RuntimeException('Выберите от 1 до 100 записей.');
 $out=[];foreach($ids as $id){if(!is_int($id)&&(!is_string($id)||!preg_match('/^[1-9][0-9]{0,9}$/D',$id)))throw new RuntimeException('Некорректный ID.');$id=(int)$id;if($id<1||$id>2147483647)throw new RuntimeException('Некорректный ID.');$out[$id]=$id;}sort($out,SORT_NUMERIC);return $out;
}
// CB-02: explicitly recognized schema groups. Ownership and MAX associations
// are protected, not silently deleted or reassigned.
function rc1720_delete_groups(): array {
 return [
  ['org1716_prefs'=>['owner_id'],'org1716_categories'=>['owner_id'],'org1716_series'=>['owner_id'],'org1716_tasks'=>['owner_id','ticket_id'],'org1716_outbox'=>['owner_id'],'org1716_history'=>['owner_id']],
  ['mxb_links'=>['uid','active_uid'],'mxb_pairings'=>['uid','open_uid'],'mxb_dialogs'=>['tid'],'mxb_actions'=>['tid'],'mxb_inbox'=>[],'mxb_outbox'=>['tid'],'mxb_ops'=>['uid','tid','message_id'],'mxb_rate'=>[],'mxb_log'=>['uid','tid'],'msg_src'=>['mid']]
 ];
}
function rc1720_delete_protected_count(array $cols,int $id): int {
 $n=0;
 foreach(['org1716_prefs'=>['owner_id'],'org1716_categories'=>['owner_id'],'org1716_series'=>['owner_id'],'org1716_tasks'=>['owner_id'],'org1716_outbox'=>['owner_id'],'org1716_history'=>['owner_id'],'mxb_links'=>['uid','active_uid'],'mxb_pairings'=>['uid','open_uid'],'mxb_ops'=>['uid'],'mxb_log'=>['uid']] as $table=>$fields)
  if(isset($cols[$table]))foreach($fields as $field)$n+=rc67_count($table,$field,$id);
 return $n;
}
function rc67_schema(): array {
 // Unknown schema is a stop condition, not an invitation to delete by guessing.
 $known=explode(' ','ai_usage announcements attempts audit auto_log cats drafts files hist incidents kb links mail_log messages orgs rem sessions settings st_log tickets tpl tseen ttypes users ticket_stages');
 $required=['users'=>['id','name','email','login','role','status','pass','sv','org','oid','shared','force_pw','verified','pending_email','totp_on','totp','rcodes','vtok','vexp','rtok','rexp','consent'],'ticket_stages'=>['id','ticket_id','created_by'],'tickets'=>['id','uid','asg','mto','inc','st','subj','is_long_term','long_term_at'],'messages'=>['id','tid','uid'],'files'=>['mid','stored'],'links'=>['a','b'],'incidents'=>['tids'],'ai_usage'=>['uid','tid'],'audit'=>['uid'],'orgs'=>['mgr'],'rem'=>['uid','tid'],'drafts'=>['uid','tid'],'tseen'=>['uid','tid'],'sessions'=>['uid'],'auto_log'=>['tid'],'hist'=>['tid'],'st_log'=>['tid'],'mail_log'=>['tid','to_email','st'],'settings'=>['k','v'],'cats'=>['ops']];
 foreach(rc1720_delete_groups() as $group)$known=array_merge($known,array_keys($group));
 $tables=[];foreach(all('SELECT TABLE_NAME,ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()') as $r){$n=$r['TABLE_NAME'];if(!in_array($n,$known,true)||strcasecmp((string)$r['ENGINE'],'InnoDB')!==0)throw new RuntimeException('Неизвестная или нетранзакционная таблица: '.$n);$tables[$n]=true;}
 $cols=[];foreach(all('SELECT TABLE_NAME,COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE()') as $r)$cols[$r['TABLE_NAME']][$r['COLUMN_NAME']]=true;
 foreach(rc1720_delete_groups() as $group){
  if(!array_intersect(array_keys($group),array_keys($tables)))continue;
  foreach($group as $t=>$fs){if(!isset($tables[$t]))throw new RuntimeException('Неполная группа таблиц: '.$t);$required[$t]=$fs;}
 }
 foreach($required as $t=>$fs)foreach($fs as $f)if(!isset($tables[$t],$cols[$t][$f]))throw new RuntimeException('Не найдена колонка '.$t.'.'.$f);
 $refs=['users'=>['tickets.uid','tickets.asg','messages.uid','audit.uid','ai_usage.uid','orgs.mgr','rem.uid','drafts.uid','tseen.uid','sessions.uid','ticket_stages.created_by'],'tickets'=>['ticket_stages.ticket_id','tickets.mto','messages.tid','links.a','links.b','ai_usage.tid','rem.tid','drafts.tid','tseen.tid','auto_log.tid','hist.tid','st_log.tid','mail_log.tid'],'messages'=>['files.mid']];
 foreach(['org1716_prefs','org1716_categories','org1716_series','org1716_tasks','org1716_outbox','org1716_history'] as $t)$refs['users'][]=$t.'.owner_id';
 foreach(['mxb_links.uid','mxb_links.active_uid','mxb_pairings.uid','mxb_pairings.open_uid','mxb_ops.uid','mxb_log.uid'] as $r)$refs['users'][]=$r;
 foreach(['org1716_tasks.ticket_id','mxb_dialogs.tid','mxb_actions.tid','mxb_outbox.tid','mxb_ops.tid','mxb_log.tid'] as $r)$refs['tickets'][]=$r;
 $refs['messages'][]='mxb_ops.message_id';$refs['messages'][]='msg_src.mid';
 foreach(all('SELECT TABLE_NAME,COLUMN_NAME,REFERENCED_TABLE_NAME,REFERENCED_COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE WHERE REFERENCED_TABLE_SCHEMA=DATABASE() AND REFERENCED_TABLE_NAME IN ("users","tickets","messages")') as $r){$key=$r['TABLE_NAME'].'.'.$r['COLUMN_NAME'];if($r['REFERENCED_COLUMN_NAME']!=='id'||!in_array($key,$refs[$r['REFERENCED_TABLE_NAME']],true))throw new RuntimeException('Неизвестная внешняя связь: '.$key);}
 // Detect new columns that look like references, including unindexed legacy columns.
 foreach($cols as $t=>$fs)foreach($fs as $f=>$_){$k=$t.'.'.$f;if(in_array($f,['uid','user_id','asg','mgr','tid','ticket_id','mid','message_id','mto','owner_id','author_id','created_by','updated_by','active_uid','open_uid'],true)&&!in_array($k,array_merge(...array_values($refs)),true)&&!in_array($k,['tseen.mid'],true))throw new RuntimeException('Требуется проверка новой связи: '.$k);}
 // Triggers can mutate other records and are outside the known release contract.
 if((int)one('SELECT COUNT(*) n FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE()')['n']!==0)throw new RuntimeException('Обнаружены триггеры БД: нужна отдельная проверка.');
 return $cols;
}
function rc67_count(string $t,string $c,int $id): int {return (int)one("SELECT COUNT(*) n FROM `$t` WHERE `$c`=?",[$id])['n'];}
function rc67_plan(string $kind,array $ids): array {
 $cols=rc67_schema();$rows=[];
 // Modern ticket associations (including serialized series templates) need a separate audit.
 // Do not widen the previously fail-closed ticket deletion scope in this account-only change.
 if($kind==='tickets'&&(isset($cols['org1716_tasks'])||isset($cols['mxb_links'])))throw new RuntimeException('Удаление заявок с расширенной схемой требует отдельного аудита связей.');
 foreach($ids as $id){
  if($kind==='tickets'){
   $t=one('SELECT id,subj,st,mto,inc,is_long_term FROM tickets WHERE id=?',[$id]);if(!$t)throw new RuntimeException('Заявка №'.$id.' не найдена. Обновите список.');
   $reason='';if((int)$t['is_long_term'])$reason='Сохранение истории длительной заявки';elseif($t['st']!=='resolved')$reason='Заявка не закрыта';elseif((int)$t['mto']||(int)$t['inc']||rc67_count('tickets','mto',$id)||rc67_count('links','a',$id)||rc67_count('links','b',$id)||(int)one('SELECT COUNT(*) n FROM incidents WHERE FIND_IN_SET(?,tids)>0',[(string)$id])['n'])$reason='Связана с другими заявками или инцидентом';
   $rows[]=['id'=>$id,'label'=>$t['subj'],'action'=>$reason?'blocked':'delete','reason'=>$reason,'messages'=>rc67_count('messages','tid',$id),'files'=>(int)one('SELECT COUNT(*) n FROM files WHERE mid IN (SELECT id FROM messages WHERE tid=?)',[$id])['n'],'mail'=>rc67_count('mail_log','tid',$id)];
  }elseif($kind==='users'){
   $u=one('SELECT id,name,email,login,status,role FROM users WHERE id=?',[$id]);if(!$u)throw new RuntimeException('Пользователь ID '.$id.' не найден. Обновите список.');
   $reason='';$history=0;if($u['role']!=='c'||$u['status']!=='del')$reason='Только ранее удалённые клиенты';elseif(rc4_user_terminal($u))$reason='Учётная запись уже окончательно удалена';
   foreach(['ticket_stages'=>['created_by'],'tickets'=>['uid','asg'],'messages'=>['uid'],'audit'=>['uid'],'ai_usage'=>['uid'],'orgs'=>['mgr']] as $tb=>$fs)foreach($fs as $f)$history+=rc67_count($tb,$f,$id);
   $history+=(int)one('SELECT COUNT(*) n FROM cats WHERE FIND_IN_SET(?,ops)>0',[(string)$id])['n'];
   $protected=rc1720_delete_protected_count($cols,$id);if($protected&&!$reason)$reason='Есть защищённые связи органайзера или MAX; требуется отдельная обработка.';
   $rows[]=['id'=>$id,'label'=>$u['name'],'email'=>$u['email'],'login'=>$u['login'],'action'=>$reason?'blocked':($history?'anonymize':'delete'),'reason'=>$reason,'history'=>$history,'protected'=>$protected];
  }else throw new RuntimeException('Неизвестная операция.');
 }
 return ['kind'=>$kind,'rows'=>$rows,'digest'=>hash('sha256',json_encode([$kind,$rows],JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR))];
}
function rc67_apply(string $kind,array $ids,string $digest): array {
 // rc65_exclusive acquired before PHP bootstrap; all API and Cron requests are excluded.
 return rc65_exclusive(function($dir)use($kind,$ids,$digest){
  $plan=rc67_plan($kind,$ids);if(!hash_equals($plan['digest'],$digest))throw new RuntimeException('Данные изменились. Повторите предварительную проверку.');
  foreach($plan['rows'] as $r)if($r['action']==='blocked')throw new RuntimeException('В списке есть записи, которые нельзя удалить.');
  $backup=rc6_secure_backup();$p=db();$files=[];$deleted=0;$anon=0;
  $p->beginTransaction();try{
   // Revalidate after backup; lock selected rows. External writers must be disabled.
   foreach($ids as $id)one('SELECT id FROM '.($kind==='tickets'?'tickets':'users').' WHERE id=? FOR UPDATE',[$id]);
   $fresh=rc67_plan($kind,$ids);if(!hash_equals($fresh['digest'],$digest))throw new RuntimeException('Данные изменились после резервирования.');
   foreach($fresh['rows'] as $r){$id=$r['id'];if($kind==='tickets'){
    foreach(all('SELECT stored FROM files WHERE mid IN (SELECT id FROM messages WHERE tid=?)',[$id]) as $f)$files[(string)$f['stored']]=true;
    q('DELETE FROM files WHERE mid IN (SELECT id FROM messages WHERE tid=?)',[$id]);
    foreach(['drafts','tseen','auto_log','mail_log','hist','st_log','rem','messages'] as $t)q("DELETE FROM `$t` WHERE tid=?",[$id]);
    q('UPDATE ai_usage SET tid=0 WHERE tid=?',[$id]);
    if(q('DELETE FROM tickets WHERE id=? AND st="resolved" AND is_long_term=0',[$id])->rowCount()!==1)throw new RuntimeException('Заявка изменилась.');$deleted++;
   }else{
    foreach(['sessions','drafts','tseen','rem'] as $t)q("DELETE FROM `$t` WHERE uid=?",[$id]);
    foreach(['un_','sf_','cols_','appearance_1720_'] as $prefix)q('DELETE FROM settings WHERE k=?',[$prefix.$id]);
    if($r['email']!==null)q('DELETE FROM mail_log WHERE to_email=? AND st IN ("queued","error")',[$r['email']]);
    if($r['action']==='delete'){if(q('DELETE FROM users WHERE id=? AND role="c" AND status="del"',[$id])->rowCount()!==1)throw new RuntimeException('Пользователь изменился.');$deleted++;}
    else{q('UPDATE users SET name="Удалённый пользователь",email=NULL,login=NULL,pending_email=NULL,force_pw=0,org="",pass=?,sv=sv+1,totp_on=0,totp=NULL,rcodes=NULL,vtok=NULL,vexp=NULL,rtok=NULL,rexp=NULL,oid=NULL,shared=0,verified=0,consent=0 WHERE id=? AND role="c" AND status="del"',[password_hash(bin2hex(random_bytes(24)),PASSWORD_DEFAULT),$id]);$anon++;}
   }}
   foreach($fresh['rows'] as $r)audit($kind==='tickets'?'Окончательное удаление заявки':($r['action']==='delete'?'Окончательное удаление клиента':'Обезличивание клиента'),'ID '.$r['id'].' · копия '.$backup['name']);
   $p->commit();
  }catch(Throwable $e){if($p->inTransaction())$p->rollBack();throw $e;}
  // File system is not transactional: never remove bytes before committing DB.
  $remaining=0;$removed=0;$uploads=__DIR__.'/uploads';
  foreach(array_keys($files) as $name){try{if(one('SELECT stored FROM files WHERE stored=? LIMIT 1',[$name]))continue;if(!d171_stored_name($name)||is_link($uploads)||is_link($uploads.'/'.$name)){$remaining++;continue;}$path=$uploads.'/'.$name;if(is_file($path)){if(@unlink($path))$removed++;else $remaining++;}elseif(file_exists($path))$remaining++;}catch(Throwable $e){$remaining++;}}
  return ['deleted'=>$deleted,'anonymized'=>$anon,'files_removed'=>$removed,'files_remaining'=>$remaining,'backup'=>$backup['name']];
 });
}
function rc67_xlsx(string $path): array {
 if(!class_exists('ZipArchive')||!class_exists('DOMDocument'))throw new RuntimeException('Для XLSX нужны PHP ZipArchive и DOM. Используйте CSV или вставку из Excel.');
 if(filesize($path)>2097152)throw new RuntimeException('XLSX должен быть не более 2 МБ.');
 $z=new ZipArchive;if($z->open($path)!==true)throw new RuntimeException('Не удалось открыть XLSX.');
 try{
  if($z->numFiles>200)throw new RuntimeException('Слишком много элементов XLSX.');$seen=[];$total=0;
  for($i=0;$i<$z->numFiles;$i++){$s=$z->statIndex($i);$n=$s['name'];$total+=$s['size'];if(isset($seen[$n])||$total>12*1048576||$s['size']>4*1048576)throw new RuntimeException('Небезопасный размер XLSX.');$seen[$n]=true;}
  $xml=function($name)use($z){$raw=$z->getFromName($name);if(!is_string($raw)||strlen($raw)>4*1048576||stripos($raw,'<!DOCTYPE')!==false||stripos($raw,'<!ENTITY')!==false||strpos($raw,"\0")!==false)throw new RuntimeException('Неподдерживаемый XML в XLSX.');$d=new DOMDocument;if(!@$d->loadXML($raw,LIBXML_NONET|LIBXML_COMPACT)||$d->doctype)throw new RuntimeException('Некорректный XML в XLSX.');return new DOMXPath($d);};
  $wb=$xml('xl/workbook.xml');$s=$wb->query('//*[local-name()="sheets"]/*[local-name()="sheet"]')->item(0);if(!$s)throw new RuntimeException('Нет листов.');$rid=$s->getAttributeNS('http://schemas.openxmlformats.org/officeDocument/2006/relationships','id');
  $rel=$xml('xl/_rels/workbook.xml.rels');$target='';foreach($rel->query('//*[local-name()="Relationship"]') as $r)if($r->getAttribute('Id')===$rid&&$r->getAttribute('TargetMode')!=='External'&&str_ends_with($r->getAttribute('Type'),'/worksheet')){$target=$r->getAttribute('Target');break;}
  $target=str_starts_with($target,'/')?substr($target,1):'xl/'.$target;if(!preg_match('~^xl/worksheets/[A-Za-z0-9_.-]+\.xml$~D',$target))throw new RuntimeException('Неподдерживаемый путь листа.');
  $strings=[];if(isset($seen['xl/sharedStrings.xml'])){$sp=$xml('xl/sharedStrings.xml');foreach($sp->query('//*[local-name()="si"]') as $si){$t='';foreach($sp->query('./*[local-name()="t"]|./*[local-name()="r"]/*[local-name()="t"]',$si) as $v)$t.=$v->textContent;$strings[]=$t;}}
  $sheet=$xml($target);$rows=[];foreach($sheet->query('//*[local-name()="sheetData"]/*[local-name()="row"]/*[local-name()="c"]') as $c){if(!preg_match('/^A[1-9][0-9]*$/D',$c->getAttribute('r')))continue;if($sheet->query('./*[local-name()="f"]',$c)->length)throw new RuntimeException('Столбец A не должен содержать формулы.');$type=$c->getAttribute('t');$v=$sheet->query('./*[local-name()="v"]',$c)->item(0);$text='';if($type==='s'){if(!$v||!ctype_digit($v->textContent)||!isset($strings[(int)$v->textContent]))throw new RuntimeException('Повреждённая таблица строк XLSX.');$text=$strings[(int)$v->textContent];}elseif($type==='inlineStr'){foreach($sheet->query('./*[local-name()="is"]/*[local-name()="t"]|./*[local-name()="is"]/*[local-name()="r"]/*[local-name()="t"]',$c) as $t)$text.=$t->textContent;}elseif($v){$text=$v->textContent;}
   $text=trim($text);if($text==='')continue;if(preg_match('/\R/u',$text)||mb_strlen($text)>120)throw new RuntimeException('Некорректная ячейка ФИО.');if(!$rows&&in_array(mb_strtolower($text),['фио','ф.и.о.','имя'],true))continue;$rows[]=$text;if(count($rows)>100)throw new RuntimeException('Не более 100 ФИО за операцию.');}
  if(!$rows)throw new RuntimeException('Первый столбец первого листа пуст.');return $rows;
 }finally{$z->close();}
}


// RC7 preparation: read-only backup and installed-file checks. No schema changes.
function rc7_backup_name($name): bool {return is_string($name)&&preg_match('/^rc6-backup-\d{8}-\d{6}-[a-f0-9]{8}\.zip$/D',$name)===1;}
function rc7_backup_entry_name(string $name): bool {
    if($name===''||strlen($name)>1024||str_contains($name,'\\')||str_contains($name,':')||preg_match('/[\x00-\x1f\x7f]/',$name))return false;
    foreach(explode('/',$name) as $part)if($part===''||$part==='.'||$part==='..')return false;
    return true;
}
function rc7_verify_backup_archive(string $path,string $key): array {
    if(!class_exists('ZipArchive')||!defined('ZipArchive::EM_AES_256'))throw new RuntimeException('Проверка AES-256 недоступна.');
    if(is_link($path)||!is_file($path)||!is_readable($path))throw new RuntimeException('Копия недоступна.');
    $before=rc65_sha($path);$z=new ZipArchive;
    if($z->open($path,ZipArchive::CHECKCONS)!==true)throw new RuntimeException('ZIP повреждён или недоступен.');
    try{
        if(!$z->setPassword($key)||$z->numFiles<2||$z->numFiles>100000)throw new RuntimeException('Недопустимый архив.');
        $seen=[];$total=0;$limit=10*1073741824;
        for($i=0;$i<$z->numFiles;$i++){
            $s=$z->statIndex($i);$name=$s['name']??'';$size=$s['size']??null;
            if(!is_string($name)||!rc7_backup_entry_name($name)||isset($seen[$name])||!is_int($size)||$size<0||($s['encryption_method']??null)!==ZipArchive::EM_AES_256||!$z->getExternalAttributesIndex($i,$ops,$attr)||(($attr>>16)&0170000)===0120000)throw new RuntimeException('Недопустимый или незашифрованный элемент.');
            $seen[$name]=$size;$total+=$size;if($total>$limit)throw new RuntimeException('Превышен лимит проверки 10 ГиБ.');
        }
        if(empty($seen['database.sql'])||empty($seen['application/config.php']))throw new RuntimeException('Отсутствует SQL или конфигурация.');
        for($i=0;$i<$z->numFiles;$i++){
            $s=$z->statIndex($i);$stream=$z->getStream($s['name']);if(!$stream)throw new RuntimeException('Невозможно расшифровать элемент.');
            $count=0;$crc=hash_init('crc32b');
            try{while(!feof($stream)){$chunk=fread($stream,65536);if($chunk===false||($chunk===''&&!feof($stream)))throw new RuntimeException('Ошибка чтения элемента.');$count+=strlen($chunk);if($count>$s['size'])throw new RuntimeException('Размер элемента не совпадает.');hash_update($crc,$chunk);}}finally{fclose($stream);}
            $actual=hash_final($crc);$expected=(int)($s['crc']??0);
            // AES AE-2 can omit CRC; libzip verifies the encrypted stream.
            if($count!==$s['size']||($expected!==0&&!hash_equals(sprintf('%08x',$expected&0xffffffff),$actual)))throw new RuntimeException('Размер или CRC не совпадает.');
        }
        $entries=count($seen);
    }finally{$z->close();}
    if(!hash_equals($before,rc65_sha($path)))throw new RuntimeException('Архив изменился во время проверки.');
    return ['entries'=>$entries,'uncompressed_bytes'=>$total,'sha256'=>$before,'checked_at'=>time()];
}
function rc7_check_backup(string $name): array {
    if(!rc7_backup_name($name))throw new RuntimeException('Недопустимое имя копии.');
    $dir=rc6_private_dir();$lock='itk_rc6_backup_'.substr(hash('sha256',(string)one('SELECT DATABASE() n')['n']),0,24);
    if((int)(one('SELECT GET_LOCK(?,0) n',[$lock])['n']??0)!==1)throw new RuntimeException('Резервирование или проверка уже выполняется.');
    try{return rc7_verify_backup_archive($dir.'/'.$name,rc6_backup_key());}finally{one('SELECT RELEASE_LOCK(?) n',[$lock]);}
}
function rc7_check_installed(string $root,?string $dir,string $current): array {
    $result=['state'=>'unknown','files'=>[],'operation'=>null];if(!$dir)return $result;
    foreach(rc65_history($dir) as $row){
        if($row['phase']!=='installed'||$row['version']!==$current)continue;
        $id=$row['id'];if(!is_string($id)||!preg_match('/^\d{8}-\d{6}-[a-f0-9]{12}$/D',$id))return ['state'=>'invalid','files'=>[],'operation'=>null];
        try{$s=rc65_read($dir.'/'.$id.'/state.json');$rows=$s['files']??null;
            if(($s['root']??null)!==$root||($s['id']??null)!==$id||($s['phase']??null)!=='installed'||($s['version']??null)!==$current||!is_array($rows)||count($rows)>10||!isset($rows['api.php'],$rows['index.html'],$rows['rc6_core.php']))throw new RuntimeException('Invalid journal');
            foreach($rows as $name=>$r){if(!is_string($name)||!rc65_allowed($name)||!is_array($r)||!is_string($r['new']??null)||!preg_match('/^[a-f0-9]{64}$/D',$r['new']))throw new RuntimeException('Invalid file');}
            $result=['state'=>'ok','files'=>[],'operation'=>$id];
            foreach($rows as $name=>$r){try{$match=hash_equals($r['new'],rc65_sha($root.'/'.$name));}catch(Throwable $e){$match=false;}$result['files'][]=['name'=>$name,'match'=>$match];if(!$match)$result['state']='mismatch';}
            return $result;
        }catch(Throwable $e){return ['state'=>'invalid','files'=>[],'operation'=>null];}
    }return $result;
}

// RC7: verification of optional, separately signed commercial entitlement. No access restriction.
function rc7_license_verify(string $payload,string $signature,string $publicKey,string $installation,int $now): array {
 $invalid=['state'=>'invalid','edition'=>null,'expires_at'=>null];
 if(strlen($payload)>16384||strlen($signature)>4096||!preg_match('/^[a-f0-9]{32}$/D',$installation)||!openssl_pkey_get_public($publicKey)||openssl_verify($payload,$signature,$publicKey,OPENSSL_ALGO_SHA256)!==1)return $invalid;
 try{$m=json_decode($payload,true,8,JSON_THROW_ON_ERROR);}catch(Throwable $e){return $invalid;}
 if(!is_array($m)||($m['format']??null)!=='itklik-license-1'||($m['product']??null)!=='IT-Klik.Podderzhka'||($m['installation']??null)!==$installation||!in_array($m['edition']??null,['professional','enterprise'],true)||!is_int($m['issued_at']??null)||$m['issued_at']<1||$m['issued_at']>$now||!is_int($m['expires_at']??null)||$m['expires_at']<=$m['issued_at'])return $invalid;
 return ['state'=>$now>=$m['expires_at']?'expired':'valid','edition'=>$m['edition'],'expires_at'=>$m['expires_at']];
}
function rc7_license_status(): array {
 global $C;$empty=['state'=>'unconfigured','edition'=>null,'expires_at'=>null];
 $id=$C['rc7_installation_id']??null;$key=$C['rc7_license_public_key']??null;if(!is_string($id)||!is_string($key)||!($dir=rc6_private_dir(false)))return $empty;
 $p=$dir.'/rc7-license.json';$sig=$dir.'/rc7-license.sig';if(!file_exists($p)&&!file_exists($sig))return $empty;
 if(is_link($p)||is_link($sig)||!is_file($p)||!is_file($sig)||!is_readable($p)||!is_readable($sig)||filesize($p)>16384||filesize($sig)>4096)return ['state'=>'invalid','edition'=>null,'expires_at'=>null];
 $b=file_get_contents($p);$s=file_get_contents($sig);if(!is_string($b)||!is_string($s))return ['state'=>'invalid','edition'=>null,'expires_at'=>null];
 return rc7_license_verify($b,$s,$key,$id,time());
}


// 1.7 Dialog: compact navigation token, no ticket access grant. 30 day lifetime.
function d17_token(int $id,int $expiry,string $key): string {
 if($id<1||$id>2147483647||$expiry<1||$expiry>4294967295||$key==='')throw new InvalidArgumentException('Invalid link inputs');
 $p=pack('NN',$id,$expiry);$mac=substr(hash_hmac('sha256',"itklik-dialog-ticket-v1\0".$p,$key,true),0,16);
 return rtrim(strtr(base64_encode($p.$mac),'+/','-_'),'=');
}
function d17_decode($token,string $key,int $now): ?int {
 if(!is_string($token)||!preg_match('/^[A-Za-z0-9_-]{32}$/D',$token)||$key==='')return null;
 $raw=base64_decode(strtr($token,'-_','+/'),true);if($raw===false||strlen($raw)!==24)return null;
 $u=unpack('Nid/Nexp',substr($raw,0,8));$id=$u['id'];$exp=$u['exp'];
 if($id<1||$id>2147483647||$exp<=$now||$exp>$now+31*86400)return null;
 return hash_equals(d17_token($id,$exp,$key),$token)?$id:null;
}
function d17_link(int $id): string {global $C;return rtrim((string)$C['site_url'],'/').'/api.php?l='.d17_token($id,time()+30*86400,(string)$C['secret']);}

// RC2: server-side communication views. Scope comes exclusively from authenticated user.
function d172_scope(array $u,bool $staff): array {
 if($staff)return ['t.mto IS NULL',[]];
 $args=[(int)$u['id']];$sql='t.mto IS NULL AND (t.uid=?';
 if(!empty($u['shared'])&&!empty($u['oid'])){$sql.=' OR owner.oid=?';$args[]=(int)$u['oid'];}
 return [$sql.')',$args];
}
function d172_cursor($v): int {if($v===null)return PHP_INT_MAX;if(!is_int($v)||$v<1)throw new InvalidArgumentException('Некорректная страница');return $v;}
function d172_page(array $rows): array { $more=count($rows)>50;$rows=array_slice($rows,0,50);return ['rows'=>$rows,'next'=>$more?(int)$rows[count($rows)-1]['id']:null]; }
function d172_brand($raw): array { $x=is_string($raw)?json_decode($raw,true):$raw;if(!is_array($x))$x=[];return ['title'=>is_string($x['title']??null)?$x['title']:'','message'=>is_string($x['message']??null)?$x['message']:'','accent'=>is_string($x['accent']??null)&&preg_match('/^#[0-9a-fA-F]{6}$/D',$x['accent'])?$x['accent']:'#08706e']; }

// RC3: bounded personal delivery journal, safe image logos and mail reply capabilities.
function d173_key(string $channel,string $id): string {return substr(hash('sha256',$channel.'|'.$id),0,32);}
function d173_seen($raw): array { $x=is_string($raw)?json_decode($raw,true):$raw;if(!is_array($x))return [];return array_slice(array_values(array_unique(array_filter($x,fn($v)=>is_string($v)&&preg_match('/^[a-f0-9]{32}$/D',$v)))), -100); }
function d173_history(array $rows,array $seen): array {usort($rows,fn($a,$b)=>($b['at']<=>$a['at'])?:strcmp($a['key'],$b['key']));$rows=array_slice($rows,0,100);foreach($rows as &$r)$r['read']=in_array($r['key'],$seen,true);unset($r);return $rows;}
function d173_logo($v): string {if($v===''||$v===null)return '';if(!is_string($v)||strlen($v)>44000||!preg_match('~^data:image/(png|jpeg);base64,([A-Za-z0-9+/=]+)$~D',$v,$m))throw new InvalidArgumentException('Допустим PNG/JPEG до 30 КБ');$b=base64_decode($m[2],true);if($b===false||strlen($b)>30720)throw new InvalidArgumentException('Логотип слишком большой');$info=@getimagesizefromstring($b);if(!$info||$info['mime']!=='image/'.$m[1]||$info[0]<1||$info[1]<1||$info[0]>512||$info[1]>512)throw new InvalidArgumentException('Проверьте тип и размеры логотипа (до 512×512)');return 'data:image/'.$m[1].';base64,'.base64_encode($b);}
function d173_brand($raw): array {$x=is_string($raw)?json_decode($raw,true):$raw;$b=d172_brand($raw);try{$b['logo']=d173_logo(is_array($x)?($x['logo']??''):'');}catch(InvalidArgumentException $e){$b['logo']='';}return $b;}
function d173_mail_tag(int $tid,string $email,int $exp,string $secret): string {return '[D17-'.$tid.'-'.$exp.'-'.substr(hash_hmac('sha256','mail-reply-v1|'.$tid.'|'.strtolower($email).'|'.$exp,$secret),0,32).']';}
function d173_mail_tid(string $subject,string $email,int $now,string $secret): ?int {if(!preg_match('/\[D17-([1-9][0-9]{0,9})-([0-9]{10})-([a-f0-9]{32})\]/D',$subject,$m))return null;$tid=(int)$m[1];$exp=(int)$m[2];if($exp<=$now||$exp>$now+31*86400)return null;return hash_equals(d173_mail_tag($tid,$email,$exp,$secret),$m[0])?$tid:null;}
function d173_attachment(string $name,string $bytes): ?array {if($bytes===''||strlen($bytes)>2097152)return null;$name=basename(str_replace('\\','/',$name));if(!preg_match('//u',$name)||preg_match('/[\x00-\x1f\x7f]/',$name)||strlen($name)>180)return null;$ext=strtolower(pathinfo($name,PATHINFO_EXTENSION));$allowed=['png'=>'image/png','jpg'=>'image/jpeg','jpeg'=>'image/jpeg','txt'=>'text/plain'];if(!isset($allowed[$ext]))return null;$mime=(new finfo(FILEINFO_MIME_TYPE))->buffer($bytes);if($mime!==$allowed[$ext])return null;if($ext==='txt'&&!preg_match('//u',$bytes))return null;if($ext!=='txt'){$im=@getimagesizefromstring($bytes);if(!$im||$im[0]>6000||$im[1]>6000)return null;}return ['name'=>$name,'bytes'=>$bytes];}

function d173_faq($raw): array { $x=is_string($raw)?json_decode($raw,true):$raw;if(!is_array($x))return []; $out=[];foreach(array_slice($x,0,6) as $r){if(!is_array($r)||!is_string($r['q']??null)||!is_string($r['a']??null))continue;$q=trim($r['q']);$a=trim($r['a']);if($q!==''&&$a!==''&&strlen($q)<=240&&strlen($a)<=900&&preg_match('//u',$q)&&preg_match('//u',$a))$out[]=['q'=>$q,'a'=>$a];}return strlen(json_encode($out,JSON_UNESCAPED_UNICODE|JSON_INVALID_UTF8_SUBSTITUTE))<=3800?$out:[];}

// Final: bounded merged notification pagination and sharded personal read state.
function d17f_offset($v): int {if($v===null)return 0;if(!is_int($v)||$v<0||$v>450||$v%50!==0)throw new InvalidArgumentException('Некорректная страница');return $v;}
function d17f_page(array $rows,array $seen,int $offset): array {usort($rows,fn($a,$b)=>($b['at']<=>$a['at'])?:strcmp($b['channel'],$a['channel'])?:strcmp($b['_order'],$a['_order']));$more=count($rows)>$offset+50&&$offset<450;$rows=array_slice($rows,$offset,50);$set=array_fill_keys($seen,true);foreach($rows as &$r){$r['read']=isset($set[$r['key']]);unset($r['_order']);}unset($r);return ['rows'=>$rows,'next'=>$more?$offset+50:null];}
function d17f_groups(array $keys): array {$out=[];foreach(d173_seen($keys) as $k)$out[substr($k,0,1)][]=$k;ksort($out,SORT_STRING);return $out;}
function d17f_merge(array $old,array $new): array {$all=array_values(array_unique(array_reverse(array_merge($old,$new))));return array_reverse(array_slice($all,0,100));}
function d17f_mail_size($n): bool {return is_int($n)&&$n>0&&$n<=12*1048576;}
function d17f_mail_from($hd): string {if(!is_object($hd)||!is_array($hd->from??null)||count($hd->from)!==1)return ''; $f=$hd->from[0];$mail=strtolower((string)($f->mailbox??'').'@'.(string)($f->host??''));return filter_var($mail,FILTER_VALIDATE_EMAIL)?$mail:'';}

// 1.7.5: managed tips, stored in a single existing settings row; no schema migration.
function rc174_tips_default(): array {return [['id'=>'screenshots','title'=>'Прикрепляйте скриншоты в один клик!','body'=>"Теперь добавлять скриншоты в заявку стало ещё проще:\n① Нажмите **Print Screen (PrtSc)** или **Win + Shift + S** на клавиатуре.\n② Выделите нужную область экрана.\n③ Вернитесь в заявку и нажмите **Ctrl + V** в поле сообщения.\nСкриншот автоматически прикрепится к заявке!",'enabled'=>true]];}
function rc174_tips_read(): array {
 $row=one('SELECT v FROM settings WHERE k=?',['rc174_tips']);if(!$row)return rc174_tips_default();
 $data=json_decode((string)$row['v'],true,16,JSON_THROW_ON_ERROR);if(!is_array($data)||!array_is_list($data)||count($data)>20)throw new RuntimeException('Некорректное хранилище подсказок.');$ids=[];foreach($data as $r){if(!is_array($r)||!is_string($r['id']??null)||!preg_match('/^(?:screenshots|[a-f0-9]{24})$/D',$r['id'])||isset($ids[$r['id']])||!is_string($r['title']??null)||!is_string($r['body']??null)||!is_bool($r['enabled']??null))throw new RuntimeException('Некорректная запись подсказки.');$ids[$r['id']]=true;}return $data;
}
function rc174_tips_change(array $rows,array $in): array {
 $action=$in['action']??null;$id=$in['id']??'';if(!is_string($id)||($id!==''&&!preg_match('/^(?:screenshots|[a-f0-9]{24})$/D',$id)))throw new InvalidArgumentException('Некорректная подсказка.');
 $i=null;foreach($rows as $j=>$r)if($r['id']===$id){$i=$j;break;}
 if($action==='save'){
  if(!is_string($in['title']??null)||!is_string($in['body']??null)||!is_bool($in['enabled']??null))throw new InvalidArgumentException('Проверьте поля подсказки.');
  $title=trim($in['title']);$body=trim($in['body']);if($title===''||$body===''||mb_strlen($title)>160||mb_strlen($body)>2000)throw new InvalidArgumentException('Заголовок до 160, текст до 2000 символов.');
  if($id!==''&&$i===null)throw new InvalidArgumentException('Подсказка не найдена.');
  $new=['id'=>$id?:bin2hex(random_bytes(12)),'title'=>$title,'body'=>$body,'enabled'=>$in['enabled']];if($i===null){if(count($rows)>=20)throw new InvalidArgumentException('Не более 20 подсказок.');$rows[]=$new;}else $rows[$i]=$new;
 }elseif($action==='move'){
  $dir=$in['direction']??null;if($i===null||!is_int($dir)||!in_array($dir,[-1,1],true))throw new InvalidArgumentException('Некорректное перемещение подсказки.');$j=$i+$dir;if($j<0||$j>=count($rows))throw new InvalidArgumentException('Подсказка уже на границе списка.');[$rows[$i],$rows[$j]]=[$rows[$j],$rows[$i]];
 }elseif($action==='toggle'||$action==='delete'){
  if($i===null)throw new InvalidArgumentException('Подсказка не найдена.');if($action==='delete')array_splice($rows,$i,1);else{if(!is_bool($in['enabled']??null))throw new InvalidArgumentException('Некорректное состояние.');$rows[$i]['enabled']=$in['enabled'];}
 }else throw new InvalidArgumentException('Неизвестное действие.');
 if(strlen(json_encode($rows,JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR))>24000)throw new InvalidArgumentException('Общий размер подсказок превышен.');return $rows;
}
function rc174_backup_target(string $dir,$name,bool $secure): string {
 if(!is_string($name)||!($secure?rc7_backup_name($name):preg_match('/^backup-\d{8}-\d{4}\.zip$/D',$name)))throw new InvalidArgumentException('Недопустимое имя копии.');
 if(is_link($dir)||!is_dir($dir))throw new RuntimeException('Каталог копий недоступен.');$root=realpath($dir);$f=$dir.'/'.$name;clearstatcache(true,$f);
 if(!$root||is_link($f)||!is_file($f)||realpath($f)!==$root.'/'.$name)throw new RuntimeException('Копия не найдена.');return $f;
}
function rc174_backup_protected(array $secure,array $legacy): ?string {
 $files=$secure?:$legacy;if(!$files)return null;usort($files,fn($a,$b)=>(filemtime($b)<=>filemtime($a))?:strcmp($b,$a));return basename($files[0]);
}

// Workspace: pins use existing settings, not article text or a new schema.
function ws1719_kb_pins(string $json,array $published): array {
 $raw=json_decode($json,true);if(!is_array($raw)||!array_is_list($raw))return [];
 $valid=array_fill_keys(array_map('intval',$published),true);$out=[];foreach($raw as $id){if(is_int($id)&&$id>0&&isset($valid[$id])&&!in_array($id,$out,true))$out[]=$id;if(count($out)===4)break;}return $out;
}
function ws1719_kb_pin_change(array $pins,int $id,bool $pinned,array $published): array {
 if($id<=0||!in_array($id,$published,true))throw new InvalidArgumentException('Закреплять можно только опубликованные статьи.');
 if(!$pinned)return array_values(array_filter($pins,fn($x)=>$x!==$id));
 if(in_array($id,$pins,true))return $pins;
 if(count($pins)>=4)throw new InvalidArgumentException('Можно закрепить не более четырёх статей. Сначала открепите одну.');
 $pins[]=$id;return $pins;
}
// Release: clients see enabled tips; admins manage all tips separately.
function rc175_tips_for_role(string $role): array {
 if($role!=='c'&&$role!=='a')return [];
 try{$tips=rc174_tips_read();}catch(Throwable $e){error_log('ITK tips storage read failed: '.get_class($e));return $role==='a'?['admin_tips'=>[],'tips_error'=>true]:['tips'=>[]];}
 return $role==='a'?['admin_tips'=>$tips]:['tips'=>array_values(array_filter($tips,fn($x)=>!empty($x['enabled'])))];
}

// Called only after publication of a verified AES copy, under the backup lock.
function rc178_rotation_plan(array $files,string $fresh): array {
 $files=array_values(array_unique($files));if(!in_array($fresh,$files,true))throw new RuntimeException('Fresh copy missing');
 usort($files,fn($a,$b)=>(filemtime($b)<=>filemtime($a))?:strcmp($b,$a));
 $other=array_values(array_filter($files,fn($f)=>$f!==$fresh));return array_slice($other,2);
}
function rc178_rotate_backups(string $fresh): void {rc1711_rotate($fresh);}

function rc1711_backup_meta(): array {return json_decode(cfg('rc1711_bk_meta','{}'),true)?:[];}
function rc1711_backup_log(string $state,string $detail): void {
 try{$rows=json_decode(cfg('rc1711_bk_log','[]'),true)?:[];array_unshift($rows,['at'=>time(),'state'=>$state,'detail'=>substr($detail,0,500)]);setcfg('rc1711_bk_log',json_encode(array_slice($rows,0,30),JSON_UNESCAPED_UNICODE|JSON_INVALID_UTF8_SUBSTITUTE|JSON_THROW_ON_ERROR));}catch(Throwable $e){error_log('ITK backup log unavailable');}
}
function rc1711_mark_backup(string $path,array $result,?string $origin=null): void {
 try{clearstatcache(true,$path);$meta=rc1711_backup_meta();$n=basename($path);$old=$meta[$n]??[];$meta[$n]=['size'=>filesize($path),'mtime'=>filemtime($path),'at'=>(int)($result['checked_at']??time()),'sha256'=>$result['sha256']??'','origin'=>$origin??($old['origin']??'unknown')];uasort($meta,fn($a,$b)=>$b['at']<=>$a['at']);setcfg('rc1711_bk_meta',json_encode(array_slice($meta,0,50,true),JSON_THROW_ON_ERROR));}catch(Throwable $e){error_log('ITK backup metadata unavailable');}
}
function rc1711_legacy_files(): array {$d=__DIR__.'/backups';return is_link($d)?[]:array_values(array_filter(glob($d.'/backup-*.zip')?:[],fn($x)=>!is_link($x)&&is_file($x)&&preg_match('/^backup-\d{8}-\d{4}\.zip$/D',basename($x))));}
function rc1711_verify_legacy(string $path): array {
 $before=rc65_sha($path);$z=new ZipArchive;if($z->open($path,ZipArchive::CHECKCONS)!==true)throw new RuntimeException('Старый ZIP не прошёл проверку.');
 try{if($z->locateName('database.sql')===false||$z->numFiles>100000)throw new RuntimeException('Старый ZIP не содержит SQL или превышает лимит.');$total=0;$seen=[];for($i=0;$i<$z->numFiles;$i++){$s=$z->statIndex($i);$name=$s['name']??'';if(!rc7_backup_entry_name($name)||isset($seen[$name])||!is_int($s['size']??null)||$s['size']<0||($total+=$s['size'])>10*1073741824)throw new RuntimeException('Недопустимый элемент старого ZIP.');$seen[$name]=1;$stream=$z->getStream($name);if(!$stream)throw new RuntimeException('Старый ZIP не читается.');$ctx=hash_init('crc32b');try{$n=hash_update_stream($ctx,$stream);}finally{fclose($stream);}if($n!==$s['size']||!hash_equals(sprintf('%08x',((int)$s['crc'])&0xffffffff),hash_final($ctx)))throw new RuntimeException('Старый ZIP повреждён.');}}finally{$z->close();}
 if(!hash_equals($before,rc65_sha($path)))throw new RuntimeException('Архив изменился.');return ['sha256'=>$before,'checked_at'=>time()];
}
// All selected survivors must be readable before any removal. No arbitrary paths accepted.
function rc1711_rotate(string $fresh,?callable $verify=null,?callable $remove=null,?array $secure=null,?array $legacy=null): array {
 $secure=$secure??rc6_backup_files();$legacy=$legacy??rc1711_legacy_files();$files=array_values(array_unique(array_merge($secure,$legacy)));if(!in_array($fresh,$secure,true))throw new RuntimeException('Нет новой защищённой копии.');
 $delete=rc178_rotation_plan($files,$fresh);$keep=array_values(array_diff($files,$delete));$verify=$verify??function($f,$isSecure){return $isSecure?rc7_verify_backup_archive($f,rc6_backup_key()):rc1711_verify_legacy($f);};
 $remove=$remove??function($f,$isSecure){$target=rc174_backup_target($isSecure?rc6_private_dir():__DIR__.'/backups',basename($f),$isSecure);if(!unlink($target))throw new RuntimeException('Не удалось удалить '.basename($f));clearstatcache(true,$target);if(file_exists($target))throw new RuntimeException('Файл остался после удаления.');};
 try{foreach($keep as $f){$r=$verify($f,in_array($f,$secure,true));rc1711_mark_backup($f,$r);} $removed=0;foreach($delete as $f){$remove($f,in_array($f,$secure,true));$removed++;rc1711_backup_log('removed',basename($f));}rc6_event('backup_rotation','ok');rc1711_backup_log('ok','Сохранено: '.count($keep).'; удалено: '.$removed);return ['kept'=>count($keep),'removed'=>$removed];}
 catch(Throwable $e){rc6_event('backup_rotation','error');rc1711_backup_log('error',($e instanceof RuntimeException?$e->getMessage():'Ошибка проверки или удаления: '.get_class($e)));throw $e;}
}
function rc1711_backup_cleanup(): array {
 $lock='itk_rc6_backup_'.substr(hash('sha256',(string)one('SELECT DATABASE() n')['n']),0,24);
 if((int)(one('SELECT GET_LOCK(?,0) n',[$lock])['n']??0)!==1)throw new RuntimeException('Резервирование занято.');
 try{$secure=rc6_backup_files();if(!$secure)throw new RuntimeException('Сначала создайте защищённую копию.');usort($secure,fn($a,$b)=>(filemtime($b)<=>filemtime($a))?:strcmp($b,$a));return rc1711_rotate($secure[0]);}finally{one('SELECT RELEASE_LOCK(?) n',[$lock]);}
}
function rc1711_backup_list(): array {
 $secure=rc6_backup_files();$legacy=rc1711_legacy_files();$protected=rc174_backup_protected($secure,$legacy);$meta=rc1711_backup_meta();$o=[];$last=0;foreach(array_merge($secure,$legacy) as $f){$n=basename($f);$size=filesize($f);$t=filemtime($f);$s=in_array($f,$secure,true);$m=$meta[$n]??[];if($s)$last=max($last,$t);$o[]=['name'=>$n,'size'=>$size,'t'=>$t*1000,'secure'=>$s,'protected'=>$n===$protected,'checked_at'=>($m['size']??null)===$size&&($m['mtime']??null)===$t?(int)($m['at']??0):0,'origin'=>$m['origin']??'unknown'];}usort($o,fn($a,$b)=>($b['t']<=>$a['t'])?:strcmp($b['name'],$a['name']));$days=max(0,(int)cfg('bk_days','0'));return ['rows'=>$o,'days'=>$days,'next_at'=>$days&&$last?$last+$days*86400-3600:0,'rotation'=>rc6_event_data('backup_rotation'),'log'=>json_decode(cfg('rc1711_bk_log','[]'),true)?:[]];
}

function rc1711_rotation_due(): bool {
 $secure=rc6_backup_files();if(!$secure||count($secure)+count(rc1711_legacy_files())<=3)return false;
 $last=rc6_event_data('backup_rotation');return $last['state']!=='error'||time()-$last['at']>=3600;
}

function rc1717_incident_number($value): int {
    if($value===null||$value===''||$value===0||$value==='0')return 0;
    if(!is_int($value)&&!is_string($value))throw new InvalidArgumentException('Укажите целый положительный номер.');
    if(!preg_match('/^[1-9][0-9]{0,9}$/D',(string)$value)||(int)$value>2147483647)throw new InvalidArgumentException('Укажите целый положительный номер.');
    return (int)$value;
}
function rc1717_incident_page($before,$search,callable $read,callable $states): array {
    $before=rc1717_incident_number($before);$search=rc1717_incident_number($search);
    $raw=$read($before,$search);$more=count($raw)>50;$raw=array_slice($raw,0,50);$rows=[];$ids=[];
    foreach($raw as $x){$ts=array_values(array_unique(array_filter(array_map('intval',explode(',',(string)$x['tids'])),fn($id)=>$id>0)));foreach($ts as $id)$ids[$id]=$id;$rows[]=['id'=>(int)$x['id'],'ts'=>$ts,'t'=>(int)$x['t']*1000];}
    $known=$states(array_values($ids));foreach($rows as &$row)$row['state']=rc4_incident_state($row['ts'],$known);unset($row);
    return ['rows'=>$rows,'next'=>$more&&$rows?(int)end($rows)['id']:0,'search'=>$search];
}
function rc4_incident_state(array $ids,array $states): string {if(!$ids)return 'unknown';$unknown=false;foreach($ids as $id){$t=$states[$id]??null;if(!$t||!empty($t['mto'])){$unknown=true;continue;}if($t['st']!=='resolved')return 'open';}return $unknown?'unknown':'resolved';}

// Terminal identities are kept only for history; never restore anonymized records.
function rc4_user_terminal(array $u): bool {if(($u['status']??$u['s']??'')!=='del')return false;$login=(string)($u['login']??'');$email=(string)($u['email']??$u['e']??'');$name=(string)($u['name']??$u['n']??'');return ($login===''&&$email==='')||(preg_match('/^deleted-\d+@invalid\.local$/Di',$email)===1&&($login===''||$login===$email||$name==='Удалённый пользователь'));}

// 1.7.16 RC1: personal administrator organizer. Kept in the established core
// allowlist so the RC4 transactional file updater and encrypted backup include it.
class Org1716Error extends RuntimeException {}
function org1716_require(bool $ok,string $msg='Некорректные данные',int $status=422):void{if(!$ok)throw new Org1716Error($msg,$status);}
function org1716_json($v):string{return json_encode($v,JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR);}
function org1716_decode($v):array{$r=json_decode((string)$v,true);return is_array($r)?$r:[];}
function org1716_tz($v):DateTimeZone{org1716_require(is_string($v)&&in_array($v,DateTimeZone::listIdentifiers(DateTimeZone::ALL_WITH_BC),true),'Выберите часовой пояс IANA');return new DateTimeZone($v);}
function org1716_local($v,DateTimeZone $tz):int{
 org1716_require(is_string($v)&&preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/D',$v)===1,'Некорректная дата');
 $naive=DateTimeImmutable::createFromFormat('!Y-m-d\TH:i',$v,new DateTimeZone('UTC'));org1716_require($naive&&$naive->format('Y-m-d\TH:i')===$v&&substr($v,0,4)>='2000'&&substr($v,0,4)<='2099','Некорректная дата');
 $n=$naive->getTimestamp();$cand=[];$offsets=[];foreach($tz->getTransitions($n-172800,$n+172800)?:[] as $tr)$offsets[(int)$tr['offset']]=true;
 foreach(array_keys($offsets) as $off){$t=$n-$off;if((new DateTimeImmutable('@'.$t))->setTimezone($tz)->format('Y-m-d\TH:i')===$v)$cand[]=$t;}
 if($cand)return min($cand); // earliest occurrence on fall-back
 // Spring-forward: first representable local minute, not a silently shifted hour.
 for($i=1;$i<=180;$i++){$w=$n+$i*60;foreach(array_keys($offsets) as $off){$t=$w-$off;if((new DateTimeImmutable('@'.$t))->setTimezone($tz)->format('Y-m-d\TH:i')===gmdate('Y-m-d\TH:i',$w))return $t;}}
 throw new Org1716Error('Недопустимое локальное время',422);
}
function org1716_next(string $current,string $anchor,string $rule):string{
 $dt=new DateTimeImmutable($current,new DateTimeZone('UTC'));$a=new DateTimeImmutable($anchor,new DateTimeZone('UTC'));$time=$a->format('H:i');
 if(in_array($rule,['daily','workdays','weekly'],true)){$dt=$dt->modify($rule==='weekly'?'+7 days':'+1 day');if($rule==='workdays')while((int)$dt->format('N')>5)$dt=$dt->modify('+1 day');return $dt->format('Y-m-d').'T'.$time;}
 if($rule==='monthly')$dt=$dt->modify('first day of next month');elseif($rule==='yearly')$dt=$dt->setDate((int)$dt->format('Y')+1,(int)$a->format('n'),1);else throw new Org1716Error('Некорректное повторение',422);
 return $dt->setDate((int)$dt->format('Y'),(int)$dt->format('n'),min((int)$a->format('j'),(int)$dt->format('t')))->format('Y-m-d').'T'.$time;
}
function org1716_admin(int $uid):bool{return (bool)one("SELECT id FROM users WHERE id=? AND role='a' AND status='on' AND force_pw=0 AND (?=0 OR totp_on=1)",[$uid,cfg('req2fa')==='1'?1:0]);}
function org1716_tx(int $uid,callable $fn){$db=db();$db->beginTransaction();try{org1716_require((bool)one("SELECT id FROM users WHERE id=? AND role='a' AND status='on' AND force_pw=0 FOR UPDATE",[$uid]),'Нет доступа',403);org1716_require(org1716_admin($uid),'Нет доступа',403);$r=$fn();$db->commit();return $r;}catch(Throwable $e){if($db->inTransaction())$db->rollBack();throw $e;}}
function org1716_prefs(int $uid):array{return one('SELECT * FROM org1716_prefs WHERE owner_id=?',[$uid])?:['timezone'=>'Asia/Yekaterinburg','digest_on'=>0,'digest_time'=>'08:00','weekdays_only'=>0,'quiet_on'=>0,'quiet_from'=>'22:00','quiet_to'=>'07:00','overdue_on'=>0,'private_text'=>0,'max_on'=>1];}
function org1716_task(int $uid,int $id,bool $lock=false):array{$t=one('SELECT * FROM org1716_tasks WHERE id=? AND owner_id=?'.($lock?' FOR UPDATE':''),[$id,$uid]);org1716_require((bool)$t,'Дело не найдено',404);return $t;}
function org1716_revision(array $t,array $in):void{org1716_require((int)($in['revision']??0)===(int)$t['revision'],'Дело изменено. Обновите список.',409);}
function org1716_text($v,int $max,bool $required=false):string{org1716_require(is_string($v)&&!str_contains($v,"\0"),'Некорректный текст');$v=trim($v);org1716_require(preg_match('//u',$v)===1&&!str_contains($v,"\0")&&preg_match_all('/./us',$v)<=$max&&(!$required||$v!==''),'Проверьте длину текста');return $v;}
function org172_ticket_exists(int $id):bool{return $id>0&&(bool)one('SELECT t.id FROM tickets t JOIN users u ON u.id=t.uid WHERE t.id=?',[$id]);}
function org1716_input(int $uid,array $in,?array $existing=null):array{
 $tz=org1716_tz($in['timezone']??org1716_prefs($uid)['timezone']);$due=($in['due']??'')!==''?org1716_local($in['due'],$tz):null;$rec=$in['repeat']??'none';org1716_require(in_array($rec,['none','daily','workdays','weekly','monthly','yearly'],true)&&($rec==='none'||$due!==null),'Для повторения укажите срок');
 $pri=$in['priority']??'normal';org1716_require(in_array($pri,['normal','high','urgent'],true));$cat=(int)($in['category_id']??0);if($cat)org1716_require((bool)one('SELECT id FROM org1716_categories WHERE id=? AND owner_id=? AND (archived=0 OR id=?)',[$cat,$uid,(int)($existing['category_id']??0)]),'Категория не найдена');
 $ticket=(int)($in['ticket_id']??0);if($ticket&&$ticket!==(int)($existing['ticket_id']??0))org1716_require(org172_ticket_exists($ticket),'Заявка не найдена');
 $items=$in['checklist']??[];org1716_require(is_array($items)&&array_is_list($items)&&count($items)<=50,'Не более 50 подзадач');$check=[];foreach($items as $x){org1716_require(is_array($x));$check[]=['text'=>org1716_text($x['text']??'',200,true),'done'=>($x['done']??false)===true];}
 $rem=$in['reminders']??[];org1716_require(is_array($rem)&&array_is_list($rem)&&count($rem)<=5,'Не более пяти напоминаний');foreach($rem as $x)org1716_require(is_int($x)&&$x>=0&&$x<=($rec==='none'?43200:1440),'Интервал: до 30 дней, для повторяющихся дел — до суток');$rem=array_values(array_unique($rem));if($due===null)$rem=[];
 return ['title'=>org1716_text($in['title']??'',200,true),'description'=>org1716_text($in['description']??'',10000),'category_id'=>$cat?:null,'priority'=>$pri,'due_at'=>$due,'due'=>$due===null?'':(string)$in['due'],'timezone'=>$tz->getName(),'ticket_id'=>$ticket?:null,'checklist'=>$check,'reminders'=>$rem,'max_notify'=>($in['max_notify']??false)===true?1:0,'repeat'=>$rec];
}
function org1716_history(int $uid,int $id,string $action):void{q('INSERT INTO org1716_history(owner_id,task_id,action,created_at) VALUES(?,?,?,?)',[$uid,$id,$action,time()]);}
function org1716_enqueue(int $uid,?int $id,int $rev,string $kind,string $channel,int $at,string $suffix=''):void{$key=hash('sha256',implode('|',[$uid,$id??0,in_array($kind,['digest','overdue'],true)?0:$rev,$kind,$channel,in_array($kind,['digest','overdue'],true)?$suffix:$at,$suffix]));q('INSERT IGNORE INTO org1716_outbox(owner_id,task_id,revision,unique_key,kind,channel,scheduled_at,next_attempt,created_at) VALUES(?,?,?,?,?,?,?,?,?)',[$uid,$id,$rev,$key,$kind,$channel,$at,$at,time()]);}
function org1716_schedule(array $t):void{if($t['status']!=='open'||$t['due_at']===null)return;$now=time();foreach(org1716_decode($t['reminders']) as $m){$at=(int)$t['due_at']-60*(int)$m;if($at<$now)continue;org1716_enqueue((int)$t['owner_id'],(int)$t['id'],(int)$t['revision'],'reminder','app',$at);if($t['max_notify'])org1716_enqueue((int)$t['owner_id'],(int)$t['id'],(int)$t['revision'],'reminder','max',$at);}}
function org1716_insert(int $uid,array $x,?int $sid=null,?string $occ=null):int{
 $now=time();q('INSERT INTO org1716_tasks(owner_id,series_id,occurrence_key,title,description,category_id,priority,due_at,timezone,ticket_id,checklist,reminders,max_notify,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',[$uid,$sid,$occ,$x['title'],$x['description'],$x['category_id'],$x['priority'],$x['due_at'],$x['timezone'],$x['ticket_id'],org1716_json($x['checklist']),org1716_json($x['reminders']),$x['max_notify'],$now,$now]);$id=(int)db()->lastInsertId();org1716_schedule(org1716_task($uid,$id));org1716_history($uid,$id,'created');return $id;
}
function org1716_series_create(int $uid,array $x):int{$next=org1716_next($x['due'],$x['due'],$x['repeat']);q('INSERT INTO org1716_series(owner_id,template,anchor_local,timezone,recurrence,next_local,next_at) VALUES(?,?,?,?,?,?,?)',[$uid,org1716_json($x),$x['due'],$x['timezone'],$x['repeat'],$next,org1716_local($next,org1716_tz($x['timezone']))]);return (int)db()->lastInsertId();}
function org1716_cancel(int $uid,int $id):void{q("UPDATE org1716_outbox SET status='cancelled',reason='task_changed' WHERE owner_id=? AND task_id=? AND status='queued'",[$uid,$id]);}
function org1716_stop_future(int $uid,array $t):void{if(!$t['series_id'])return;q('UPDATE org1716_series SET active=0 WHERE owner_id=? AND id=?',[$uid,$t['series_id']]);foreach(all("SELECT id FROM org1716_tasks WHERE owner_id=? AND series_id=? AND occurrence_key>? AND status='open' AND due_at>=? FOR UPDATE",[$uid,$t['series_id'],$t['occurrence_key'],time()]) as $r){$id=(int)$r['id'];org1716_cancel($uid,$id);q("UPDATE org1716_tasks SET status='archived',archived_at=?,updated_at=?,revision=revision+1 WHERE id=? AND owner_id=?",[time(),time(),$id,$uid]);org1716_history($uid,$id,'series_stopped');}}
function org1716_summary(int $uid,?array $prefs=null):array{$tz=org1716_tz(($prefs??org1716_prefs($uid))['timezone']);$d=new DateTimeImmutable('today',$tz);$a=$d->getTimestamp();$b=$d->modify('+1 day')->getTimestamp();$week=$d->modify('+7 days')->getTimestamp();$tomorrow=$d->modify('+2 days')->getTimestamp();return array_map('intval',one("SELECT COALESCE(SUM(status='open' AND due_at>=? AND due_at<?),0) today,COALESCE(SUM(status='open' AND due_at<?),0) overdue,COALESCE(SUM(status='open' AND due_at>=? AND due_at<?),0) week,COALESCE(SUM(status='open'),0) active,COALESCE(SUM(status='done'),0) done,COALESCE(SUM(status='open' AND due_at>=? AND due_at<?),0) tomorrow,COALESCE(SUM(status='open' AND due_at IS NULL),0) no_due FROM org1716_tasks WHERE owner_id=?",[$a,$b,time(),$a,$week,$b,$tomorrow,$uid]));}
function org1716_public(array $t):array{foreach(['id','owner_id','revision','max_notify','series_id','ticket_id','category_id','due_at','completed_at','archived_at'] as $k)$t[$k]=$t[$k]===null?null:(int)$t[$k];unset($t['owner_id']);$t['checklist']=org1716_decode($t['checklist']);$t['reminders']=org1716_decode($t['reminders']);$t['due']=$t['due_at']===null?'':(new DateTimeImmutable('@'.$t['due_at']))->setTimezone(org1716_tz($t['timezone']))->format('Y-m-d\TH:i');return $t;}
function org1716_list(int $uid,array $in):array{
 $p=org1716_prefs($uid);$tz=org1716_tz($p['timezone']);$day=new DateTimeImmutable('today',$tz);$start=$day->getTimestamp();$end=$day->modify('+1 day')->getTimestamp();$filter=$in['filter']??'today';$w=['owner_id=?'];$args=[$uid];
 switch($filter){case 'today':case 'tomorrow':case 'week':$window=rc1717_org_window($day,$filter);$w[]="status='open' AND due_at>=? AND due_at<?";array_push($args,...$window);break;case 'current':$w[]="status='open' AND (due_at IS NULL OR due_at>=?)";$args[]=time();break;case 'no_due':$w[]="status='open' AND due_at IS NULL";break;case 'everything':break;case 'overdue':$w[]="status='open' AND due_at<?";$args[]=time();break;case 'upcoming':$w[]="status='open' AND due_at>=?";$args[]=$end;break;case 'done':$w[]="status IN ('done','archived')";break;case 'calendar':$from=org1716_local(($in['day']??$day->format('Y-m-d')).'T00:00',$tz);$until=(new DateTimeImmutable('@'.$from))->setTimezone($tz)->modify('+1 day')->getTimestamp();$w[]='due_at>=? AND due_at<?';array_push($args,$from,$until);break;default:$w[]="status='open'";}
 $search=org1716_text($in['q']??'',200);if($search!==''){$w[]='(LOCATE(?,title)>0 OR LOCATE(?,description)>0)';array_push($args,$search,$search);}$pri=$in['priority']??'';if(in_array($pri,['normal','high','urgent'],true)){$w[]='priority=?';$args[]=$pri;}$cat=(int)($in['category_id']??0);if($cat){$w[]='category_id=?';$args[]=$cat;}
 $page=max(1,min(10000,(int)($in['page']??1)));$where=implode(' AND ',$w);$order=($in['order']??'due')==='priority'?"FIELD(priority,'urgent','high','normal'),due_at IS NULL,due_at,id DESC":"due_at IS NULL,due_at,FIELD(priority,'urgent','high','normal'),id DESC";$rows=all("SELECT * FROM org1716_tasks WHERE $where ORDER BY $order LIMIT 51 OFFSET ".(($page-1)*50),$args);$more=count($rows)>50;$rows=array_slice($rows,0,50);
 $cats=all('SELECT id,name,archived FROM org1716_categories WHERE owner_id=? ORDER BY archived,name',[$uid]);$notices=all("SELECT o.id,o.task_id,o.scheduled_at,t.title FROM org1716_outbox o JOIN org1716_tasks t ON t.id=o.task_id AND t.owner_id=o.owner_id WHERE o.owner_id=? AND o.channel='app' AND o.status='sent' AND t.status='open' AND t.revision=o.revision ORDER BY o.scheduled_at DESC LIMIT 5",[$uid]);
 return ['rows'=>array_map('org1716_public',$rows),'more'=>$more,'page'=>$page,'summary'=>org1716_summary($uid,$p),'next_reminder'=>rc1717_org_next_reminder($uid),'prefs'=>$p,'categories'=>$cats,'notices'=>$notices];
}
function rc1717_queue_scope(string $filter,int $uid): array {
    if($filter==='unassigned')return ["t.mto IS NULL AND t.st<>'resolved' AND COALESCE(t.asg,0)=0",[]];
    if($filter==='my')return ["t.mto IS NULL AND t.st<>'resolved' AND t.asg=?",[$uid]];
    return ['',[]];
}
function rc1717_org_tomorrow(array $task,int $now): int {
    $tz=org1716_tz($task['timezone']);
    $day=(new DateTimeImmutable('@'.$now))->setTimezone($tz)->modify('+1 day')->format('Y-m-d');
    $clock=$task['due_at']===null?'09:00':(new DateTimeImmutable('@'.$task['due_at']))->setTimezone($tz)->format('H:i');
    return org1716_local($day.'T'.$clock,$tz);
}
function rc1717_org_metadata(int $uid): array {
    return ['prefs'=>org1716_prefs($uid),'categories'=>all('SELECT id,name,archived FROM org1716_categories WHERE owner_id=? ORDER BY archived,name',[$uid])];
}
function rc1717_org_next_reminder(int $uid): ?int {
    $r=one("SELECT MIN(o.next_attempt) next_at FROM org1716_outbox o JOIN org1716_tasks t ON t.id=o.task_id AND t.owner_id=o.owner_id WHERE o.owner_id=? AND o.channel='app' AND o.kind='reminder' AND o.status='queued' AND t.status='open' AND t.revision=o.revision",[$uid]);
    return isset($r['next_at'])?(int)$r['next_at']:null;
}
function org1716_dispatch(string $a,int $uid,array $in):array{
 org1716_require(org1716_admin($uid),'Нет доступа',403);
 if(!one('SELECT owner_id FROM org1716_prefs WHERE owner_id=?',[$uid]))org1716_tx($uid,function()use($uid){if(q("INSERT IGNORE INTO org1716_prefs(owner_id,timezone) VALUES(?,'Asia/Yekaterinburg')",[$uid])->rowCount())foreach(['Серверы','Безопасность','Обслуживание','Личное'] as $name)q('INSERT IGNORE INTO org1716_categories(owner_id,name) VALUES(?,?)',[$uid,$name]);});
 if($a==='org1716_meta')return rc1717_org_metadata($uid);
 if($a==='org1716_summary')return ['next_reminder'=>rc1717_org_next_reminder($uid),'summary'=>org1716_summary($uid),'upcoming'=>array_map('org1716_public',all("SELECT * FROM org1716_tasks WHERE owner_id=? AND status='open' AND due_at IS NOT NULL ORDER BY due_at LIMIT 5",[$uid]))];
 if($a==='org1716_related'){
  $tid=(int)($in['ticket_id']??0);org1716_require(org172_ticket_exists($tid),'Заявка не найдена',404);
  $rows=all("SELECT * FROM org1716_tasks WHERE owner_id=? AND ticket_id=? AND status<>'archived' ORDER BY status='done',due_at IS NULL,due_at,id DESC LIMIT 4",[$uid,$tid]);
  return ['rows'=>array_map('org1716_public',array_slice($rows,0,3)),'more'=>count($rows)>3];
 }
 if($a==='org1716_list')return org1716_list($uid,$in);
 if($a==='org1716_get'){$id=(int)($in['id']??0);$t=org1716_task($uid,$id);return ['task'=>org1716_public($t),'ticket_available'=>org172_ticket_exists((int)$t['ticket_id']),'history'=>all('SELECT action,created_at FROM org1716_history WHERE owner_id=? AND task_id=? ORDER BY id DESC LIMIT 50',[$uid,$id]),'delivery'=>all('SELECT kind,channel,status,scheduled_at,reason,sent_at FROM org1716_outbox WHERE owner_id=? AND task_id=? ORDER BY id DESC LIMIT 50',[$uid,$id]),'series'=>$t['series_id']?one('SELECT recurrence,active FROM org1716_series WHERE owner_id=? AND id=?',[$uid,$t['series_id']]):null];}
 return org1716_tx($uid,function()use($a,$uid,$in){
  if($a==='org1716_prefs'){$tz=org1716_tz($in['timezone']??'');$d=$in['digest_time']??'08:00';$from=$in['quiet_from']??'22:00';$to=$in['quiet_to']??'07:00';foreach([$d,$from,$to] as $v)org1716_require(is_string($v)&&preg_match('/^(?:[01]\d|2[0-3]):[0-5]\d$/D',$v)===1,'Некорректное время');$f=fn($k)=>($in[$k]??false)===true?1:0;org1716_require(!$f('quiet_on')||$from!==$to,'Начало и конец тихих часов должны отличаться');q('INSERT INTO org1716_prefs(owner_id,timezone,digest_on,digest_time,weekdays_only,quiet_on,quiet_from,quiet_to,overdue_on,private_text,max_on) VALUES(?,?,?,?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE timezone=VALUES(timezone),digest_on=VALUES(digest_on),digest_time=VALUES(digest_time),weekdays_only=VALUES(weekdays_only),quiet_on=VALUES(quiet_on),quiet_from=VALUES(quiet_from),quiet_to=VALUES(quiet_to),overdue_on=VALUES(overdue_on),private_text=VALUES(private_text),max_on=VALUES(max_on)',[$uid,$tz->getName(),$f('digest_on'),$d,$f('weekdays_only'),$f('quiet_on'),$from,$to,$f('overdue_on'),$f('private_text'),$f('max_on')]);if(!$f('max_on'))q("UPDATE org1716_outbox SET status='cancelled',reason='channel_disabled' WHERE owner_id=? AND channel='max' AND status='queued'",[$uid]);return ['ok'=>1];}
  if($a==='org1716_category'){$name=org1716_text($in['name']??'',100,true);$id=(int)($in['id']??0);if($id){org1716_require((bool)one('SELECT id FROM org1716_categories WHERE owner_id=? AND id=?',[$uid,$id]),'Категория не найдена',404);q('UPDATE org1716_categories SET name=?,archived=? WHERE owner_id=? AND id=?',[$name,!empty($in['archived'])?1:0,$uid,$id]);}else q('INSERT INTO org1716_categories(owner_id,name) VALUES(?,?) ON DUPLICATE KEY UPDATE archived=0',[$uid,$name]);return ['ok'=>1];}
  if($a==='org1716_create'){$x=org1716_input($uid,$in);$sid=$x['repeat']==='none'?null:org1716_series_create($uid,$x);return ['ok'=>1,'id'=>org1716_insert($uid,$x,$sid,$sid?$x['due']:null)];}
  $id=(int)($in['id']??0);$t=org1716_task($uid,$id,true);org1716_revision($t,$in);$now=time();
  if($a==='org1716_postpone'){
   org1716_require($t['status']==='open','Перенос доступен для активного дела');
   $due=rc1717_org_tomorrow($t,$now);
   org1716_cancel($uid,$id);q('UPDATE org1716_tasks SET due_at=?,revision=revision+1,updated_at=? WHERE id=? AND owner_id=?',[$due,$now,$id,$uid]);org1716_schedule(org1716_task($uid,$id));org1716_history($uid,$id,'postponed');return ['ok'=>1,'due_at'=>$due];
  }
  if($a==='org1716_update'){$x=org1716_input($uid,$in,$t);org1716_require($t['status']==='open','Редактирование доступно для активного дела');$sid=$t['series_id'];$occ=$t['occurrence_key'];if(($in['scope']??'one')==='future'){if($sid)org1716_stop_future($uid,$t);if($x['repeat']!=='none'){$sid=org1716_series_create($uid,$x);$occ=$x['due'];}else{$sid=null;$occ=null;}}elseif(!$sid&&$x['repeat']!=='none'){$sid=org1716_series_create($uid,$x);$occ=$x['due'];}
   org1716_cancel($uid,$id);q('UPDATE org1716_tasks SET title=?,description=?,category_id=?,priority=?,due_at=?,timezone=?,ticket_id=?,checklist=?,reminders=?,max_notify=?,series_id=?,occurrence_key=?,revision=revision+1,updated_at=? WHERE id=? AND owner_id=?',[$x['title'],$x['description'],$x['category_id'],$x['priority'],$x['due_at'],$x['timezone'],$x['ticket_id'],org1716_json($x['checklist']),org1716_json($x['reminders']),$x['max_notify'],$sid,$occ,$now,$id,$uid]);org1716_schedule(org1716_task($uid,$id));org1716_history($uid,$id,'updated');return ['ok'=>1];}
  if($a==='org1716_stop_series'){org1716_require(!empty($t['series_id']),'Дело не повторяется');org1716_stop_future($uid,$t);org1716_history($uid,$id,'series_stopped');return ['ok'=>1];}
  if($a==='org1716_send'){org1716_require($t['status']==='open','Дело завершено');org1716_require((bool)org1716_prefs($uid)['max_on']&&org1716_recipient($uid)!==null,'MAX выключен или не привязан');$n=one("SELECT COUNT(*) n FROM org1716_outbox WHERE owner_id=? AND kind='manual' AND created_at>=?",[$uid,$now-3600]);$last=one("SELECT id FROM org1716_outbox WHERE owner_id=? AND task_id=? AND kind='manual' AND created_at>=?",[$uid,$id,$now-60]);org1716_require((int)$n['n']<10&&!$last,'Лимит отправки. Повторите позже.',429);org1716_enqueue($uid,$id,(int)$t['revision'],'manual','max',$now,(string)intdiv($now,60));return ['ok'=>1,'status'=>'queued'];}
  $states=['org1716_complete'=>'done','org1716_reopen'=>'open','org1716_archive'=>'archived'];org1716_require(isset($states[$a]),'Неизвестное действие',404);$status=$states[$a];if($status==='done')org1716_require($t['status']==='open','Дело уже завершено');if($status==='open')org1716_require($t['status']!=='open','Дело уже открыто');org1716_cancel($uid,$id);q('UPDATE org1716_tasks SET status=?,completed_at=?,archived_at=?,revision=revision+1,updated_at=? WHERE owner_id=? AND id=?',[$status,$status==='done'?$now:($status==='archived'?$t['completed_at']:null),$status==='archived'?$now:null,$now,$uid,$id]);if($status==='open')org1716_schedule(org1716_task($uid,$id));org1716_history($uid,$id,$status);return ['ok'=>1];
 });
}
function org1716_recipient(int $uid):?string{$c=mx64_config();if(empty($c['enabled'])||!org1716_admin($uid))return null;foreach($c['rows']??[] as $r)if((int)($r['uid']??0)===$uid&&preg_match('/^[1-9][0-9]{0,18}$/D',(string)($r['recipient']??'')))return (string)$r['recipient'];return null;}
function org1716_generate(int $now):void{
 foreach(all("SELECT s.id,s.owner_id FROM org1716_series s JOIN users u ON u.id=s.owner_id WHERE s.active=1 AND s.next_at<=? AND u.role='a' AND u.status='on' AND u.force_pw=0 ORDER BY s.next_at LIMIT 20",[$now+87000]) as $s){$uid=(int)$s['owner_id'];if(!org1716_admin($uid))continue;org1716_tx($uid,function()use($s,$uid,$now){$r=one('SELECT * FROM org1716_series WHERE id=? AND owner_id=? AND active=1 FOR UPDATE',[$s['id'],$uid]);if(!$r)return;$tz=org1716_tz($r['timezone']);$local=$r['next_local'];$at=(int)$r['next_at'];$n=0;while($at<$now-300&&$n++<1000){$local=org1716_next($local,$r['anchor_local'],$r['recurrence']);$at=org1716_local($local,$tz);}if($at>=$now-300&&$at<=$now+87000){$x=org1716_decode($r['template']);$x['due_at']=$at;$x['due']=$local;$x['checklist']=array_map(fn($v)=>['text'=>$v['text'],'done'=>false],$x['checklist']);if($x['category_id']&&!one('SELECT id FROM org1716_categories WHERE owner_id=? AND id=? AND archived=0',[$uid,$x['category_id']]))$x['category_id']=null;if($x['ticket_id']&&!one('SELECT id FROM tickets WHERE id=?',[$x['ticket_id']]))$x['ticket_id']=null;if(!one('SELECT id FROM org1716_tasks WHERE series_id=? AND occurrence_key=?',[$r['id'],$local]))org1716_insert($uid,$x,(int)$r['id'],$local);$local=org1716_next($local,$r['anchor_local'],$r['recurrence']);$at=org1716_local($local,$tz);}q('UPDATE org1716_series SET next_local=?,next_at=? WHERE id=?',[$local,$at,$r['id']]);});}
}
function org1716_periodic(int $now):void{foreach(all('SELECT * FROM org1716_prefs WHERE max_on=1 AND (digest_on=1 OR overdue_on=1) ORDER BY owner_id LIMIT 100') as $p){$uid=(int)$p['owner_id'];if(!org1716_admin($uid))continue;$tz=org1716_tz($p['timezone']);$today=(new DateTimeImmutable('@'.$now))->setTimezone($tz);if(!empty($p['weekdays_only'])&&(int)$today->format('N')>5)continue;$day=$today->format('Y-m-d');$at=org1716_local($day.'T'.$p['digest_time'],$tz);if($now<$at||$now>$at+1800)continue;org1716_tx($uid,function()use($p,$uid,$at,$now,$day){if($p['digest_on'])org1716_enqueue($uid,null,0,'digest','max',$at,$day);if($p['overdue_on'])foreach(all("SELECT id,revision FROM org1716_tasks WHERE owner_id=? AND status='open' AND due_at<? ORDER BY due_at LIMIT 20",[$uid,$now]) as $t)org1716_enqueue($uid,(int)$t['id'],(int)$t['revision'],'overdue','max',$at,$day);});}}
function org1716_quiet_until(int $now,array $p):int{if(empty($p['quiet_on']))return $now;$tz=org1716_tz($p['timezone']);$d=(new DateTimeImmutable('@'.$now))->setTimezone($tz);$h=$d->format('H:i');$from=$p['quiet_from'];$to=$p['quiet_to'];if($from===$to)return $now;if($from<$to){if($h<$from||$h>=$to)return $now;}elseif($h>=$from)$d=$d->modify('+1 day');elseif($h>=$to)return $now;return org1716_local($d->format('Y-m-d').'T'.$to,$tz);}
// RC2: plain text (no markup injection) with the documented MAX inline link button.
function org1716_payload(array $row,?array $task,array $prefs):array{
 $kind=(string)$row['kind'];$tz=org1716_tz($prefs['timezone']??($task['timezone']??'Asia/Yekaterinburg'));
 if($kind==='digest'){$sum=org1716_summary((int)$row['owner_id'],$prefs);$day=(new DateTimeImmutable('now',$tz))->format('d.m.Y');return mx176_link_payload("☀️ Доброе утро!\n\nВаш план на сегодня, $day\n\nЗапланировано дел: {$sum['today']}\nПросрочено: {$sum['overdue']}",'Мои дела','organizer');}
 if(!$task)throw new RuntimeException('Task unavailable');
 $title=!empty($prefs['private_text'])?'Запланированное дело':preg_replace('/[\p{Cc}\p{Cf}]+/u',' ',(string)$task['title']);
 $label=$kind==='overdue'?'⚠️ Просроченное дело':($kind==='manual'?'📌 Дело':'🔔 Напоминание');
 $due=$task['due_at']===null?'Без срока':(new DateTimeImmutable('@'.$task['due_at']))->setTimezone(org1716_tz($task['timezone']))->format('d.m.Y, H:i');
 $pri=['normal'=>'Обычный','high'=>'Высокий','urgent'=>'Срочный'][$task['priority']]??'Обычный';
 $remaining=$task['due_at']===null?null:(int)$task['due_at']-time();
 $timing=$remaining===null?'':($remaining<=0?"\nСрок выполнения истёк.":($kind==='reminder'?"\nДо срока: ".max(1,(int)ceil($remaining/60)).' мин.':''));
 return mx176_link_payload("$label\n\n$title\n\n📅 $due$timing\nПриоритет: $pri",'Открыть дело','organizer?task='.(int)$task['id']);
}
function org1716_worker():array{
 $now=time();org1716_generate($now);org1716_periodic($now);
 // If the process died after dispatch, the remote outcome is ambiguous; never auto-resend.
 $unknown=0;$errors=0;$deferred=0;
 try{$unknown=mx64_lock(fn()=>q("UPDATE org1716_outbox SET status='unknown',reason='lease_expired' WHERE status='sending' AND lease_until<?",[$now])->rowCount());}catch(Mx1717Busy $e){$deferred++;}
 $started=microtime(true);foreach(all("SELECT * FROM org1716_outbox WHERE status='queued' AND next_attempt<=? ORDER BY next_attempt,id LIMIT 20",[$now]) as $r){if(microtime(true)-$started>12)break;$uid=(int)$r['owner_id'];$id=(int)$r['id'];$t=$r['task_id']?one('SELECT * FROM org1716_tasks WHERE id=? AND owner_id=?',[$r['task_id'],$uid]):null;$p=org1716_prefs($uid);$valid=org1716_admin($uid)&&(!$r['task_id']||($t&&$t['status']==='open'&&(int)$t['revision']===(int)$r['revision']));if((int)$r['scheduled_at']<$now-86400||!$valid||($r['channel']==='max'&&!$p['max_on'])||($r['kind']==='digest'&&!$p['digest_on'])||($r['kind']==='overdue'&&!$p['overdue_on'])){q("UPDATE org1716_outbox SET status='cancelled',reason='not_current' WHERE id=? AND status='queued'",[$id]);continue;}
  if($r['channel']==='app'){q("UPDATE org1716_outbox SET status='sent',sent_at=? WHERE id=? AND status='queued'",[time(),$id]);continue;}
  $until=$r['kind']==='manual'?$now:org1716_quiet_until($now,$p);if($until>$now){q("UPDATE org1716_outbox SET next_attempt=?,reason='quiet_hours' WHERE id=? AND status='queued'",[$until,$id]);continue;}$recipient=org1716_recipient($uid);if($recipient===null){q("UPDATE org1716_outbox SET status='failed',reason='max_unavailable' WHERE id=? AND status='queued'",[$id]);$errors++;continue;}
  try{$status=mx1717_organizer_dispatch($r,$recipient);if($status==='unknown')$unknown++;elseif($status==='failed')$errors++;}catch(Mx1717Busy $e){$deferred++;continue;}
 }
 // Retain deduplication records for live tasks, only prune old terminal deliveries of archived tasks.
 q("DELETE o FROM org1716_outbox o JOIN org1716_tasks t ON t.id=o.task_id WHERE t.status='archived' AND o.status IN ('sent','failed','cancelled','unknown') AND o.created_at<?",[$now-30*86400]);
 return ['unknown'=>$unknown,'errors'=>$errors,'deferred'=>$deferred];
}
