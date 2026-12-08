<?php
require_once __DIR__.'/rc65_guard.php';
rc65_enter(__DIR__);
$backupCode=[];foreach(['api.php','index.html','inc.php','cron.php','max_notify.php','rc6_core.php','rc65_guard.php','rc65_update.php','email_layout.php','analytics.php','ticket_intake.php','ai_gateway.php','max_bot.php','max_dialog.php','max_webhook.php','max_bot_schema.sql'] as $name)$backupCode[$name]=hash_file('sha256',__DIR__.'/'.$name);
// Запуск по расписанию (каждые 5 минут): повтор неотправленных писем и напоминания сотрудникам.
require __DIR__.'/inc.php';
require_once __DIR__.'/max_notify.php';
require_once __DIR__.'/rc65_update.php';
require_once __DIR__.'/max_bot.php';
$GLOBALS['rc1711_backup_origin']='cron';
if(PHP_SAPI!=='cli'&&(!is_string($C['cron_key']??null)||$C['cron_key']===''||!is_string($_GET['key']??null)||!hash_equals($C['cron_key'],$_GET['key']))){http_response_code(403);exit('403');}
class Itk1713CronDeferred extends RuntimeException {}
$lock='itklik_cron_'.substr(hash('sha256',(string)$C['db_name']),0,32);
try{$state=rc1717_cron_lock_state(one('SELECT GET_LOCK(?,0) ok',[$lock])['ok']??null);}catch(Throwable $e){$state='error';}
if($state==='busy'){echo 'cron already running';exit;}
if($state!=='acquired'){http_response_code(503);error_log('ITK cron lock unavailable');echo 'cron lock unavailable';exit(PHP_SAPI==='cli'?1:0);}
$started=microtime(true);$partial=false;$mayWrite=true;$exitCode=0;$response='cron failed';
try{
rc6_event('cron','running');
try{
foreach(all('SELECT id FROM mail_log WHERE st="queued" AND tries<5 AND next_at<=? LIMIT 30',[time()]) as $m)deliver((int)$m['id']);}catch(Throwable $e){$partial=true;error_log('ITK stability cron mail failed: '.get_class($e));}
try{
$now=time();foreach(all('SELECT r.id FROM rem r JOIN users u ON u.id=r.uid JOIN tickets t ON t.id=r.tid WHERE r.at<=? AND r.sent=0 AND u.status="on" ORDER BY r.at,r.id LIMIT 100',[$now]) as $r)rc1717_queue_reminder((int)$r['id'],$now);
}catch(Throwable $e){$partial=true;error_log('ITK stability cron reminders failed: '.get_class($e));}
foreach(['autoclose','fetch_inbox','escalate','run_automation','weekly_digest','d17_feedback_run'] as $task){try{$r=$task();if($task==='fetch_inbox'&&cfg('i_host')!==''&&!is_int($r))$partial=true;}catch(Throwable $e){$partial=true;error_log('ITK stability cron component '.$task.' failed: '.get_class($e));}}
// A05: suspend unsafe legacy automatic purge until transactional retention is accepted.
if((int)cfg('retain','0')>0)error_log('ITK stability: automatic retention purge suspended; use reviewed manual deletion.');
try{ev_flush();}catch(Throwable $e){$partial=true;error_log('ITK stability cron events failed: '.get_class($e));}
// Independent MAX delivery must not interrupt mail, reminders or backups.
try{$mx=mx64_run();if(!empty($mx['unknown'])||!empty($mx['errors']))$partial=true;}catch(Mx1717Busy $e){error_log('ITK MAX worker deferred: busy');}catch(Throwable $e){$partial=true;error_log('ITK RC6.4 MAX worker error: '.get_class($e));try{setcfg('mx64_last',json_encode(['at'=>time(),'error'=>'worker/config']));}catch(Throwable $ignored){}}
// 1.7.18: двусторонний бот MAX (входящая и исходящая очереди). Независим от почты и прежнего транспорта.
try{$mxb=mxb_worker(15.0);if(!empty($mxb['errors']))$partial=true;}catch(Throwable $e){$partial=true;error_log('ITK MXB worker failed: '.get_class($e));}
try{$org=org1716_worker();if(!empty($org['unknown'])||!empty($org['errors']))$partial=true;}catch(Throwable $e){$partial=true;error_log('ITK organizer worker failed: '.get_class($e));}
setcfg('cron_last',(string)time());rc6_event('cron',$partial?'error':'ok',rc6_elapsed($started));
// Backups must exclude API and Cron writers. If lock conversion fails, defer to next run;
// do not perform application writes after the shared lock may have been lost.
if(($newBackup=rc6_auto_backup_due())||rc1711_rotation_due()){
 $h=$GLOBALS['rc65_guard']??null;$d=$GLOBALS['rc65_dir']??null;$mayWrite=false;
 if(!is_resource($h)||!$d||!flock($h,LOCK_EX|LOCK_NB)){error_log('ITK backup deferred: exclusive lock unavailable');throw new Itk1713CronDeferred('backup deferred');}
 if(file_exists($d.'/maintenance')){error_log('ITK backup deferred: maintenance');throw new Itk1713CronDeferred('backup deferred');}
 foreach($backupCode as $name=>$hash){clearstatcache(true,__DIR__.'/'.$name);if(!is_string($hash)||hash_file('sha256',__DIR__.'/'.$name)!==$hash){error_log('ITK backup deferred: code changed');throw new Itk1713CronDeferred('backup deferred');}}
 $GLOBALS['rc65_exclusive']=true;$GLOBALS['CFGC']=null;$mayWrite=true;
 try{rc65_exclusive(fn($dir)=>$newBackup?auto_backup():rc1711_backup_cleanup());}catch(Throwable $e){$partial=true;rc6_event($newBackup?'backup':'backup_rotation','error');rc6_event('cron','error',rc6_elapsed($started));error_log('ITK backup failed: '.get_class($e));}
}
if($partial){http_response_code(500);$exitCode=1;}
$response=$partial?'completed with component errors':'ok';
}catch(Itk1713CronDeferred $e){if($partial){http_response_code(500);$response='completed with component errors; backup deferred';$exitCode=1;}else $response='backup deferred';}catch(Throwable $e){if($mayWrite)rc6_event('cron','error',rc6_elapsed($started));http_response_code(500);error_log('ITK RC6 cron failed: '.get_class($e));$response='cron failed';$exitCode=1;}finally{try{$released=one('SELECT RELEASE_LOCK(?) ok',[$lock])['ok']??null;if($released!==1&&$released!=='1')throw new RuntimeException('Cron lock release unconfirmed');}catch(Throwable $e){http_response_code(500);$exitCode=1;$response='cron lock release unconfirmed';error_log('ITK cron lock release unconfirmed');}}

echo $response;
if(!empty($exitCode)&&PHP_SAPI==='cli')exit($exitCode);
