<?php
// Stable update guard. Must be called before application bootstrap by API and Cron.
function rc65_storage(array $config, string $root): ?string {
    $raw=$config['rc6_private_dir']??''; if(!is_string($raw)||$raw===''||is_link($raw))return null;
    $p=realpath($raw);$root=realpath($root);if(!$p||!$root||!is_dir($p)||!is_writable($p)||(fileperms($p)&0077))return null;
    $doc=PHP_SAPI==='cli'?$root:(realpath(($_SERVER['DOCUMENT_ROOT']??'')?:$root)?:$root);
    foreach([$root,$doc] as $r)if($p===$r||str_starts_with($p,$r.'/')||str_starts_with($r,$p.'/'))return null;
    for($r=$root;$r!==dirname($r);$r=dirname($r))if(basename($r)==='domains'&&($p===$r||str_starts_with($p,$r.'/')))return null;
    if(stat($p)['dev']!==stat($root)['dev'])return null;
    $d=$p.'/rc65-'.substr(hash('sha256',$root),0,20);
    if(!is_dir($d)&&!@mkdir($d,0700)&&!is_dir($d))return null;
    if(is_link($d)||(fileperms($d)&0077)||!is_writable($d))return null;
    return $d;
}
function rc65_lock(string $dir, int $mode) {
    $p=$dir.'/access.lock';if(is_link($p))throw new RuntimeException('Недопустимый lock.');$h=fopen($p,'c');
    if(!$h||!chmod($p,0600)||!flock($h,$mode|LOCK_NB)){if(is_resource($h))fclose($h);throw new RuntimeException('Система занята. Повторите позже.');}return $h;
}
function rc1717_exclusive_route(string $sapi,string $method,$action,string $script): bool {
    if($sapi==='cli'||basename($script)!=='api.php')return false;
    if($method==='GET')return $action==='backup';
    return $method==='POST'&&in_array($action,['rc65_apply','rc65_rollback','rc67_delete_apply','rc6_backup_create','rc174_backup_delete','rc1711_backup_rotate','backup','user_edit','user_act','acct_del','rc62_release_user','cfg_save','tpls_save','tpl_add','lt_settings','user_org','org_del','mxb_admin_migrate'],true);
}
function rc65_enter(string $root): void {
    $config=require $root.'/config.php';$d=rc65_storage($config,$root);
    try{if(!$d){error_log('ITK guard: private storage unavailable');throw new RuntimeException('private storage unavailable');}$exclusive=rc1717_exclusive_route(PHP_SAPI,(string)($_SERVER['REQUEST_METHOD']??''),$_GET['a']??'',(string)($_SERVER['SCRIPT_FILENAME']??''));$h=rc65_lock($d,$exclusive?LOCK_EX:LOCK_SH);if(file_exists($d.'/maintenance')){fclose($h);throw new RuntimeException('maintenance');}$GLOBALS['rc65_guard']=$h;$GLOBALS['rc65_exclusive']=$exclusive;$GLOBALS['rc65_dir']=$d;}
    catch(Throwable $e){http_response_code(503);if(PHP_SAPI==='cli'){fwrite(STDERR,"ITK maintenance or busy\n");exit(75);}header('Content-Type: application/json; charset=utf-8');header('Cache-Control: no-store');header('Retry-After: 30');echo json_encode(['err'=>'Выполняется обслуживание системы. Повторите позже.'],JSON_UNESCAPED_UNICODE);exit;}
}
function rc65_exclusive(callable $fn) {
    $d=$GLOBALS['rc65_dir']??null;$h=$GLOBALS['rc65_guard']??null;
    if(!$d||!is_resource($h))throw new RuntimeException('Настройте закрытый каталог резервирования и обновлений.');
    // Exclusive requests acquire the lock before loading any application code.
    if(empty($GLOBALS['rc65_exclusive']))throw new RuntimeException('Требуется исключительная блокировка.');
    if(file_exists($d.'/maintenance'))throw new RuntimeException('Требуется восстановление из закрытого журнала.');
    return $fn($d); // exclusive lock held until request shutdown
}
