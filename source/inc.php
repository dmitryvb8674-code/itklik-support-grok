<?php
$C=require __DIR__.'/config.php';
require_once __DIR__.'/email_layout.php';
require_once __DIR__.'/rc6_core.php';
date_default_timezone_set($C['tz']);
mb_internal_encoding('UTF-8');
const CATS=['Доступ и пароли','Почта','Сертификаты','Оборудование','Другое'];
const PR=['high'=>'Высокий','normal'=>'Обычный','low'=>'Низкий'];
const MT=[
 'evc'=>['Заявка №{id}: {events}',"Здравствуйте, {name}!\n\n{summary}\n\nОткрыть заявку: {link}{rate_block}"],
 'evo'=>['Заявка №{id}: {events}',"{summary}\n\n{history}Открыть: {link}"],
 'welcome'=>['Добро пожаловать в IT-клик.Поддержка',"Здравствуйте, {name}!\n\nВаш аккаунт создан. Войти и создать заявку можно здесь: {link}\n\nЕсли пароль не задан, воспользуйтесь ссылкой «Забыли пароль?» на странице входа."],
 'reset'=>['Сброс пароля',"Здравствуйте, {name}!\n\nЧтобы задать новый пароль, перейдите по ссылке (действует 1 час):\n{link}\n\nЕсли вы не запрашивали сброс, просто проигнорируйте это письмо."],
 'remind'=>['Напоминание по заявке №{id}',"Напоминание: заявка №{id} «{subject}».\n\nОткрыть: {link}"],
 'verify'=>['Подтвердите email',"Здравствуйте, {name}!\n\nЧтобы завершить регистрацию, подтвердите адрес электронной почты (ссылка действует 3 суток):\n{link}"],
 'digest'=>['Сводка службы поддержки за неделю',"{text}\n\n{link}"],
];
const STN=['new'=>'Новая','open'=>'В работе','waiting'=>'Ждём клиента','long_term'=>'Длительная','resolved'=>'Решена'];
const EVN=['stage'=>'Этап работы','long_term'=>'Длительная заявка','created'=>'Создание заявки','client_reply'=>'Ответ клиента','operator_reply'=>'Ответ специалиста','status'=>'Изменение статуса','priority'=>'Изменение приоритета','assign'=>'Назначение исполнителя','due_soon'=>'Скоро истекает срок','overdue'=>'Просрочка','closed'=>'Заявка закрыта','client_remind'=>'Напоминание об ответе','noreply'=>'Заявка без ответа','suggest'=>'Предложено закрытие'];
const EVA=['c'=>['stage','long_term','created','operator_reply','status','priority','assign','closed','client_remind'],'o'=>['created','client_reply','status','priority','assign','due_soon','overdue','closed','noreply','suggest']];
function db(){static $p;global $C;if(!$p)$p=new PDO("mysql:host={$C['db_host']};dbname={$C['db_name']};charset=utf8mb4",$C['db_user'],$C['db_pass'],[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);return $p;}
function q($sql,$a=[]){$s=db()->prepare($sql);$s->execute($a);return $s;}
function one($sql,$a=[]){return q($sql,$a)->fetch();}
function all($sql,$a=[]){return q($sql,$a)->fetchAll();}
$CFGC=null;
function cfg($k,$d=''){global $CFGC;if(in_array($k,['m_name','m_brand','m_footer'],true))return 'Служба технической поддержки';if($CFGC===null){$CFGC=[];foreach(all("SELECT k,v FROM settings WHERE LEFT(k,10)<>'d173_imap_' AND LEFT(k,6)<>'mx64e_' AND LEFT(k,10)<>'d17f_seen_' AND LEFT(k,10)<>'d173_seen_' AND LEFT(k,9)<>'d172_org_' AND LEFT(k,16)<>'appearance_1720_'") as $r)$CFGC[$r['k']]=$r['v'];}if(!array_key_exists($k,$CFGC)){$r=one('SELECT v FROM settings WHERE k=?',[$k]);$CFGC[$k]=$r?(string)$r['v']:'';}$v=$CFGC[$k];return $v!==''?$v:$d;}
function setcfg($k,$v){global $CFGC;q('REPLACE INTO settings(k,v) VALUES(?,?)',[$k,(string)$v]);if($CFGC!==null)$CFGC[$k]=(string)$v;}
function enc($s){global $C;$iv=random_bytes(16);return base64_encode($iv.openssl_encrypt($s,'aes-256-cbc',hash('sha256',$C['secret'],true),OPENSSL_RAW_DATA,$iv));}
function dec($s){global $C;$b=base64_decode((string)$s);if(strlen($b)<17)return '';return (string)openssl_decrypt(substr($b,16),'aes-256-cbc',hash('sha256',$C['secret'],true),OPENSSL_RAW_DATA,substr($b,0,16));}
function link_t($id){global $C;return $C['site_url'].'/#t-'.$id;}
// ---- Почта ----
function notify($k,$to,$v,$tid=null){if(!is_string($to)||!filter_var($to,FILTER_VALIDATE_EMAIL)||str_ends_with(strtolower($to),'@invalid.local'))return 0;if($k!=='reset'&&cfg("mn_$k",'1')==='0')return 0;
 $u=one('SELECT id,status,verified FROM users WHERE email=?',[$to]);if($u&&($u['status']!=='on'||(!$u['verified']&&$k!=='verify'&&$k!=='reset')))return 0;if($k!=='reset'&&$u&&in_array($k,explode(',',cfg('un_'.$u['id'])),true))return 0;
 if($tid&&isset($v['link'])&&$v['link']===link_t($tid))$v['link']=d17_link((int)$tid);
 $d=MT[$k];$s=cfg("mt_{$k}_s")?:$d[0];$b=cfg("mt_{$k}_b")?:$d[1];$r=[];foreach($v as $a=>$x)$r['{'.$a.'}']=$x;if($tid&&strpos($b,'{rate}')!==false)$r['{rate}']=rate_links($tid);$s=strtr($s,$r);$b=strtr($b,$r);
 if($tid){$protected=$k==='evc'&&cfg('d173_imap','0')==='1';$tag=$protected?d173_mail_tag((int)$tid,$to,time()+30*86400,(string)$GLOBALS['C']['secret']):ttag($tid);$s=itk1713_subject($s,$tag,$protected);if(in_array($k,['evc'],true)&&cfg('i_host'))$b="##- Ответьте выше этой строки -##\n\n".$b;}
 return send_mail($to,$s,$b,$tid);}
function itk1713_subject(string $subject,string $tag,bool $prefix): string {$subject=preg_replace('/\R+/u',' ',$subject)??'';$subject=mb_substr($subject,0,max(0,250-mb_strlen($tag)-1));return $prefix?$tag.' '.$subject:$subject.' '.$tag;}
const ITK1713_SMTP_UNCERTAIN='SMTP: результат отправки не подтверждён; проверьте журнал сервера';
class Itk1713SmtpUncertain extends RuntimeException {}
function send_mail($to,$s,$b,$tid=null){if(!is_string($to)||!filter_var($to,FILTER_VALIDATE_EMAIL)||str_ends_with(strtolower($to),'@invalid.local'))return 0;q('INSERT INTO mail_log(tid,to_email,subject,body,st,t,next_at) VALUES(?,?,?,?,"queued",?,?)',[$tid,$to,mb_substr($s,0,250),$b,time(),time()]);$id=(int)db()->lastInsertId();return $id;} // v1.6: SMTP выполняется cron, не задерживает ответ клиенту
function deliver($id){
 $lock='itklik_mail_v16_'.(int)$id;
 if((int)(one('SELECT GET_LOCK(?,0) ok',[$lock])['ok']??0)!==1)return;
 try{
 $m=one('SELECT * FROM mail_log WHERE id=?',[$id]);if(!$m||$m['st']!=='queued'||(int)$m['tries']>=5||(int)$m['next_at']>time()||in_array(($m['err']??''),['Адрес пользователя изменён',ITK1713_SMTP_UNCERTAIN],true))return;
 $n=(int)$m['tries']+1;
 // Persist an in-flight marker before contacting the transport. If the process crashes or the
 // final database write fails after acceptance, automatic retry is deliberately suppressed.
 q('UPDATE mail_log SET st="error",tries=?,err=?,next_at=0 WHERE id=?',[$n,ITK1713_SMTP_UNCERTAIN,$id]);
 try{if(!filter_var($m['to_email'],FILTER_VALIDATE_EMAIL))throw new Exception('Некорректный адрес получателя');$via=transport($m['to_email'],$m['subject'],$m['body'],isset($m['tid'])?(int)$m['tid']:null);}
 catch(Throwable $e){$uncertain=$e instanceof Itk1713SmtpUncertain;q('UPDATE mail_log SET st=?,tries=?,err=?,next_at=? WHERE id=?',[$uncertain||$n>=5?'error':'queued',$n,$uncertain?ITK1713_SMTP_UNCERTAIN:mb_substr($e->getMessage(),0,250),$uncertain?0:time()+min(3600,300*($n*$n)),$id]);if(cfg('m_method','auto')==='smtp')rc6_event('smtp','error');return;}
 q('UPDATE mail_log SET st="sent",via=?,tries=?,err=NULL WHERE id=?',[$via,$n,$id]);if($via==='SMTP')rc6_event('smtp','ok');
 }finally{q('SELECT RELEASE_LOCK(?)',[$lock]);}
}
function mail_options($tid=null){global $C;return [
 'site'=>(string)$C['site_url'],
 'accent'=>itklik_email_color(cfg('m_color','#0C9992')),
 'brand'=>mb_substr(cfg('m_brand','Служба технической поддержки'),0,80),
 'footer'=>mb_substr(cfg('m_footer','Служба технической поддержки'),0,120),
 'ticket'=>(int)$tid,
 'ticket_url'=>$tid?d17_link((int)$tid):'',
 'ticket_match'=>static function(string $url,int $ticket)use($C): bool {
   $u=parse_url($url);$site=parse_url(rtrim((string)$C['site_url'],'/').'/api.php');
   if(!$u||!$site||($u['path']??'')!==($site['path']??''))return false;
   $q=[];parse_str($u['query']??'',$q);
   if(isset($q['a'])&&$q['a']!=='dialog_link')return false;
   return d17_decode($q['k']??$q['l']??null,(string)$C['secret'],time())===$ticket;
 },
 'details'=>'IT-клик технологии · ИП Боровинских Дмитрий Владимирович · ОГРНИП 320745600016076 · 04.02.2020 · 2020-2026',
];}
function transport($to,$s,$b,$tid=null){$meth=cfg('m_method','auto');if($meth!=='mail'&&cfg('m_host')){try{smtp_send($to,$s,$b,$tid);return 'SMTP';}catch(Throwable $e){rc6_event('smtp','error');if($meth==='smtp'||$e instanceof Itk1713SmtpUncertain)throw $e;}}return php_mail($to,$s,$b,$tid);}
function php_mail($to,$s,$b,$tid=null){global $C;$from=cfg('m_from')?:'noreply@'.(parse_url($C['site_url'],PHP_URL_HOST)?:'localhost');
 if(!filter_var($from,FILTER_VALIDATE_EMAIL))throw new Exception('Неверный адрес отправителя');
 $msg=itklik_email_mime($s,$b,mail_options($tid));
 $name=mb_substr(cfg('m_name','Служба технической поддержки'),0,100);
 $h="From: =?UTF-8?B?".base64_encode($name)."?= <$from>\r\nMIME-Version: 1.0\r\n".$msg['header'].rt_hdr();
 if(!@mail($to,'=?UTF-8?B?'.base64_encode($s).'?=',$msg['body'],$h))throw new Exception('Функция mail() вернула ошибку');return 'PHP mail()';}
// Socket writes may be partial. A failure during DATA is ambiguous and must not auto-retry/fallback.
function itk1713_smtp_write($f,string $wire): void {for($off=0,$len=strlen($wire);$off<$len;){$n=@fwrite($f,substr($wire,$off,65536));if($n===false||$n===0)throw new RuntimeException('SMTP: ошибка записи');$off+=$n;}}
function itk1713_smtp_response($f): int {$code=null;for($i=0;$i<100;$i++){$l=fgets($f,515);if($l===false||!preg_match('/^(\d{3})([ -])[^\r\n]*\r?\n$/D',$l,$m)||($code!==null&&$code!==(int)$m[1]))throw new RuntimeException('SMTP: неполный или некорректный ответ');$code=(int)$m[1];if($m[2]===' ')return $code;}throw new RuntimeException('SMTP: слишком длинный ответ');}
function smtp_send($to,$s,$b,$tid=null){global $C;$host=cfg('m_host');$port=(int)cfg('m_port','465');$sec=cfg('m_sec','ssl');$u=cfg('m_user');$p=dec(cfg('m_pass'));$from=cfg('m_from')?:$u;
 if(!filter_var($from,FILTER_VALIDATE_EMAIL)||!filter_var($to,FILTER_VALIDATE_EMAIL))throw new Exception('Неверный адрес отправителя или получателя');
 if(!preg_match('/^[a-zA-Z0-9.:-]+$/D',(string)$host)||$port<1||$port>65535)throw new Exception('Некорректные настройки SMTP');
 $me=parse_url($C['site_url'],PHP_URL_HOST)?:'localhost';
 $f=@stream_socket_client(($sec==='ssl'?'ssl://':'tcp://')."$host:$port",$en,$es,15);if(!$f)throw new Exception('SMTP: нет соединения с сервером');stream_set_timeout($f,15);
 $cmd=function($c,$ok)use($f){if($c!==null)itk1713_smtp_write($f,$c."\r\n");$code=itk1713_smtp_response($f);if(!in_array($code,(array)$ok,true))throw new RuntimeException('SMTP: код ответа '.$code);return $code;};
 try{$cmd(null,220);$cmd("EHLO $me",250);
  if($sec==='tls'){$cmd('STARTTLS',220);if(!stream_socket_enable_crypto($f,true,STREAM_CRYPTO_METHOD_TLS_CLIENT))throw new Exception('SMTP: не удалось включить TLS');$cmd("EHLO $me",250);}
  if($u!==''){$cmd('AUTH LOGIN',334);$cmd(base64_encode($u),334);$cmd(base64_encode($p),235);}
  $cmd("MAIL FROM:<$from>",250);$cmd("RCPT TO:<$to>",[250,251]);$cmd('DATA',354);
  $msg=itklik_email_mime($s,$b,mail_options($tid));
  $head="Date: ".date('r')."\r\nFrom: =?UTF-8?B?".base64_encode(cfg('m_name','Служба технической поддержки'))."?= <$from>\r\nTo: <$to>".rt_hdr()."\r\nSubject: =?UTF-8?B?".base64_encode($s)."?=\r\nMessage-ID: <".bin2hex(random_bytes(8))."@$me>\r\nMIME-Version: 1.0\r\n".$msg['header']."\r\n\r\n";
  $wire=$head.$msg['body'];$wire=preg_replace('/(?<=\r\n)\./','..',$wire); // SMTP dot-stuffing
  try{itk1713_smtp_write($f,$wire."\r\n.\r\n");$accepted=itk1713_smtp_response($f);}catch(Throwable $e){throw new Itk1713SmtpUncertain(ITK1713_SMTP_UNCERTAIN,0,$e);}if($accepted!==250){if($accepted>=400&&$accepted<=599)throw new RuntimeException('SMTP: сообщение отклонено, код '.$accepted);throw new Itk1713SmtpUncertain(ITK1713_SMTP_UNCERTAIN);}
 }finally{@fwrite($f,"QUIT\r\n");@fclose($f);}}

// ---- v1.1 ----
function rt_hdr(){$r=cfg('m_reply');return filter_var($r,FILTER_VALIDATE_EMAIL)?"\r\nReply-To: <$r>":'';}
function ttag($id){global $C;return '[#'.$id.'-'.substr(hash_hmac('sha256',(string)$id,$C['secret']),0,6).']';}
function staff_emails($t){if($t['asg']){$a=one('SELECT email FROM users WHERE id=? AND status="on"',[$t['asg']]);if($a)return [$a['email']];}return array_column(all('SELECT email FROM users WHERE role="o" AND status="on"'),'email');}
function audit($act,$d=''){global $me;q('INSERT INTO audit(uid,act,detail,ip,t) VALUES(?,?,?,?,?)',[$me['id']??null,mb_substr($act,0,60),mb_substr($d,0,500),$_SERVER['REMOTE_ADDR']??'',time()]);}
function hist($tid,$x,$vis=1){q('INSERT INTO hist(tid,txt,t,vis) VALUES(?,?,?,?)',[$tid,$x,time(),$vis]);}
function lt_stage_history($tid,$text){hist($tid,$text);$hid=(int)db()->lastInsertId();if(cfg('lt_notify','1')!=='1')alog('lt_stage_silent',(int)$tid,'Уведомление отключено',(string)$hid);}
function alog($rule,$tid,$detail,$k=null){$s=q('INSERT IGNORE INTO auto_log(t,rule,tid,detail,k) VALUES(?,?,?,?,?)',[time(),$rule,$tid,mb_substr($detail,0,300),$k]);return $s->rowCount()>0;}
$EVQ=[];
function ev($tid,$type,$d=[]){global $EVQ;$EVQ[(int)$tid][]=['t'=>$type]+$d;}
function ev_on($e,$a){if($e==='stage')return $a==='c'&&cfg('lt_notify','1')==='1';if($e==='long_term')return $a==='c';if(in_array($e,['noreply','suggest'],true))return true;$def=['c'=>['created','operator_reply','closed','client_remind'],'o'=>['created','client_reply','assign','due_soon','overdue']];return cfg("ne_{$e}_{$a}",in_array($e,$def[$a],true)?'1':'0')==='1';}
function ev_line($e){switch($e['t']){
 case 'stage':return itk1713_email_quote((string)($e['text']??'Этап обновлён'));
 case 'long_term':return 'Заявка переведена в длительную. Следите за этапами в кабинете.';
 case 'created':return 'Создана заявка.';
 case 'operator_reply':return "Ответ специалиста:\n".itk1713_email_quote((string)($e['text']??''));
 case 'client_reply':return "Ответ клиента:\n".itk1713_email_quote((string)($e['text']??''));
 case 'status':return 'Статус изменён: '.(STN[$e['old']??'']??'—').' → '.(STN[$e['new']??'']??'—');
 case 'priority':return 'Приоритет изменён: '.(PR[$e['old']??'']??'—').' → '.(PR[$e['new']??'']??'—');
 case 'assign':return 'Исполнитель: '.($e['name']??'не назначен');
 case 'due_soon':return 'Скоро истекает срок: '.date('d.m.Y H:i',(int)($e['due']??0));
 case 'overdue':return 'Срок истёк: '.date('d.m.Y H:i',(int)($e['due']??0));
 case 'closed':return 'Заявка закрыта.';
 case 'client_remind':return 'Напоминаем: мы ждём вашего ответа по этой заявке.';
 case 'noreply':return 'Заявка без ответа уже '.(int)($e['min']??0).' мин.';
 case 'suggest':return 'Предлагается закрыть заявку: клиент не отвечает '.(int)($e['days']??0).' дн.';}
 return '';}
function ev_flush(){global $EVQ,$me;if(!$EVQ)return;$Q=$EVQ;$EVQ=[];
 if(function_exists('mxb_enqueue_from_events'))mxb_enqueue_from_events($Q); // 1.7.18: уведомления клиентам в MAX (не прерывает операцию)
 foreach($Q as $tid=>$list){$t=one('SELECT t.*,u.name cn,u.email ce,u.org co FROM tickets t JOIN users u ON u.id=t.uid WHERE t.id=?',[$tid]);if(!$t)continue;
  foreach(['c','o'] as $aud){
   $ev=array_values(array_filter($list,fn($e)=>in_array($e['t'],EVA[$aud],true)&&ev_on($e['t'],$aud)));if(!$ev)continue;
   $ty=array_column($ev,'t');if(in_array('closed',$ty,true))$ev=array_values(array_filter($ev,fn($e)=>$e['t']!=='status'));
   if($aud==='c')$to=[$t['ce']];else{$to=staff_emails($t);if(in_array('overdue',$ty,true))$to=array_unique(array_merge($to,array_column(all('SELECT email FROM users WHERE role="a" AND status="on"'),'email')));}
   $actor=strtolower($me['email']??'');
   foreach($to as $em){
    if(!is_string($em)||!filter_var($em,FILTER_VALIDATE_EMAIL)||str_ends_with(strtolower($em),'@invalid.local'))continue;
    if($aud==='o'&&$actor!==''&&strtolower($em)===$actor)continue;
    $u=one('SELECT id,name,verified,status FROM users WHERE email=?',[$em]);if(!$u||!$u['verified']||$u['status']!=='on')continue;$off=explode(',',cfg('un_'.$u['id']));
    $mine=array_values(array_filter($ev,fn($e)=>!in_array($e['t'],$off,true)));if(!$mine)continue;
    $evs=implode(', ',array_unique(array_map(fn($e)=>mb_strtolower(EVN[$e['t']]),$mine)));$lines=[];
    foreach($mine as $e)$lines[]=($e['t']==='created'&&$aud==='o')?'Создана заявка. Клиент: '.preg_replace('/\R+/u',' ',$t['cn']).(!empty($e['text'])?"\n".itk1713_email_quote(mb_substr($e['text'],0,1500)):''):ev_line($e);
    $clean=fn($v)=>preg_replace('/\R+/u',' ',(string)$v);
    $sum="Заявка №{$t['id']}\nТема: ".$clean($t['subj'])."\nСтатус: ".(STN[$t['st']]??$t['st']).' · приоритет: '.(PR[$t['pri']]??$t['pri']);
    if($aud==='o')$sum.="\nКлиент: ".$clean($t['cn'])."\nОрганизация: ".$clean($t['co']??'—');
    $sum.="\n\n".implode("\n\n",$lines);
    $hs='';if($aud==='o'&&cfg('n_hist','0')==='1'){$ms=array_reverse(all('SELECT m.w,m.body,m.t,u.name FROM messages m JOIN users u ON u.id=m.uid WHERE m.tid=? AND m.w<>"n" ORDER BY m.id DESC LIMIT 5',[$tid]));$hs="История переписки:\n".implode("\n",array_map(fn($m)=>'— '.($m['w']==='c'?'Клиент':'Специалист').' · '.preg_replace('/\R+/u',' ',(string)$m['name']).' ('.date('d.m H:i',(int)$m['t']).'): '.itk1713_email_quote(mb_substr($m['body'],0,300)),$ms))."\n\n";}
    $rb=($aud==='c'&&in_array('closed',$ty,true))?"\n\nОбратная связь:\n".rate_links($tid):'';
    notify($aud==='c'?'evc':'evo',$em,['id'=>$tid,'subject'=>$t['subj'],'name'=>$u['name']??$t['cn'],'client'=>$t['cn'],'text'=>'','events'=>$evs,'summary'=>$sum,'history'=>$hs,'rate_block'=>$rb,'link'=>link_t($tid)],$tid);}}}}
function autoclose(){if(cfg('au_close_allow','0')!=='1')return 0;$n=(int)cfg('auto','0');if($n<1)return 0;$c=0;$cut=time()-$n*86400;
 foreach(all('SELECT t.id FROM tickets t WHERE t.st="waiting" AND t.is_long_term=0 AND (SELECT MAX(m.t) FROM messages m WHERE m.tid=t.id AND m.w<>"n")<? LIMIT 50',[$cut]) as $candidate){
  $pdo=db();global $EVQ;$old=$EVQ;$pdo->beginTransaction();try{$t=one('SELECT * FROM tickets WHERE id=? FOR UPDATE',[$candidate['id']]);$last=one('SELECT MAX(t) last_t FROM messages WHERE tid=? AND w<>"n"',[$candidate['id']]);if(!$t||$t['st']!=='waiting'||(int)$t['is_long_term']||$last['last_t']===null||(int)$last['last_t']>=$cut){$pdo->rollBack();continue;}
  $by=$t['asg']?:(int)(one('SELECT id FROM users WHERE role="a" AND status="on" ORDER BY id LIMIT 1')['id']??0);if(!$by){$pdo->rollBack();continue;}
  $x='Заявка закрыта автоматически: от вас не было ответа более '.$n.' дн. Если вопрос остался, откройте заявку повторно.';
  q('INSERT INTO messages(tid,w,uid,body,t) VALUES(?,"o",?,?,?)',[$t['id'],$by,$x,time()]);setst($t['id'],'resolved');hist($t['id'],'Автозакрытие: нет ответа клиента '.$n.' дн.');
  alog('autoclose',(int)$t['id'],'Закрыта автоматически, ожидание '.$n.' дн.');ev($t['id'],'operator_reply',['text'=>$x]);ev($t['id'],'closed',[]);ev_flush();$pdo->commit();$c++;}catch(Throwable $e){if($pdo->inTransaction())$pdo->rollBack();$EVQ=$old;throw $e;}}
 ev_flush();return $c;}
function mpart($s,$pre='',int $depth=0,?int &$budget=null){if($budget===null)$budget=120;if($depth>8||$budget--<=0)return null;
 if(strtolower((string)($s->disposition??''))==='attachment')return null;foreach(array_merge($s->parameters??[],$s->dparameters??[]) as $param)if(in_array(strtolower((string)($param->attribute??'')),['name','filename'],true))return null;
 if(empty($s->parts)){return (int)($s->type??-1)===0&&in_array(strtolower((string)($s->subtype??'')),['plain','html'],true)?[$pre===''?'1':$pre,$s]:null;}$html=null;
 foreach(array_slice($s->parts,0,30) as $i=>$pt){$sec=$pre===''?(string)($i+1):$pre.'.'.($i+1);$r=mpart($pt,$sec,$depth+1,$budget);if($r){if(strtolower((string)$r[1]->subtype)==='plain')return $r;if(!$html)$html=$r;}}return $html;}
function mail_text($box,$no,$secure=false){$s=imap_fetchstructure($box,$no,$secure?FT_UID:0);if(!$s){if($secure)throw new RuntimeException('IMAP structure unavailable');return '';}$p=mpart($s);if(!$p)return '';$pt=$p[1];if($secure&&((int)$pt->type!==0||!in_array(strtolower((string)$pt->subtype),['plain','html'],true)||strtolower((string)($pt->disposition??''))==='attachment'||(int)($pt->bytes??0)>262144))return ''; $b=imap_fetchbody($box,$no,$p[0],FT_PEEK|($secure?FT_UID:0));if(!is_string($b)){if($secure)throw new RuntimeException('IMAP body unavailable');return '';}if($secure&&strlen($b)>262144)return '';
 if($pt->encoding==3){$b=base64_decode($b,$secure);if($b===false){if($secure)throw new RuntimeException('Invalid MIME base64');return '';}}elseif($pt->encoding==4)$b=quoted_printable_decode($b);
 $cs='UTF-8';foreach(($pt->parameters??[]) as $x)if(strtolower($x->attribute)==='charset')$cs=$x->value;
 if($cs&&strtoupper($cs)!=='UTF-8')$b=@mb_convert_encoding($b,'UTF-8',$cs);
 if(strtolower($pt->subtype)==='html')$b=html_entity_decode(strip_tags(preg_replace('~<br\s*/?>|</p>|</div>~i',"\n",$b)),ENT_QUOTES,'UTF-8');
 return $b;}
function clean_reply($b){$b=str_replace("\r\n","\n",$b);$b=preg_split('/##-\s*Ответьте выше этой строки\s*-##/u',$b)[0];$o=[];
 foreach(explode("\n",$b) as $l){if(preg_match('/^\s*(>|-{3,}\s*(Original|Исходное)|On .{5,}wrote:|.{5,}написал\(а\):?\s*$|От:\s|From:\s)/iu',$l))break;$o[]=$l;}
 return mb_substr(trim(implode("\n",$o)),0,10000);}
function d173_imap_parts($s,string $prefix='',int $depth=0,?int &$budget=null): array {if($budget===null)$budget=120;if($depth>8||$budget<=0)return []; $out=[];foreach(array_slice($s->parts??[],0,30) as $i=>$p){if(--$budget<0)break;$sec=$prefix===''?(string)($i+1):$prefix.'.'.($i+1);if((int)$p->type===1){$out=array_merge($out,d173_imap_parts($p,$sec,$depth+1,$budget));}else{$name='';foreach(array_merge($p->parameters??[],$p->dparameters??[]) as $param){if(in_array(strtolower($param->attribute),['name','filename'],true))$name=(string)$param->value;}if($name!==''||strtolower((string)($p->disposition??''))==='attachment')$out[]=[$sec,$p,$name];}if(count($out)>20)break;}return array_slice($out,0,21);}
function d173_imap_import($box,string $mailbox,int $no,string $from,string $subj,int $expectedValidity): int {global $C,$EVQ;$tid=d173_mail_tid($subj,$from,time(),(string)$C['secret']);if(!$tid)return 0;$status=imap_status($box,$mailbox,SA_UIDVALIDITY);$uid=$no;if(!$status||(int)($status->uidvalidity??0)!==$expectedValidity||$expectedValidity<1||!$uid)throw new RuntimeException('IMAP UID недоступен');$key='d173_imap_'.substr(hash('sha256',$mailbox.'|'.cfg('i_user').'|'.$status->uidvalidity.'|'.$uid),0,36);
 $t=one('SELECT t.id,t.uid,t.st FROM tickets t JOIN users u ON u.id=t.uid WHERE t.id=? AND t.mto IS NULL AND u.email=? AND u.verified=1 AND u.status="on" AND u.role="c"',[$tid,$from]);if(!$t)return 0;
 $structure=imap_fetchstructure($box,$no,FT_UID);if(!$structure)throw new RuntimeException('IMAP структура недоступна');$text=clean_reply(mail_text($box,$no,true));$attachments=[];$rejected=0;$total=0;foreach(d173_imap_parts($structure) as [$sec,$part,$name]){if(count($attachments)>=5||empty($part->bytes)||$part->bytes>3000000||$total>3145728){$rejected++;continue;}$raw=imap_fetchbody($box,$no,$sec,FT_PEEK|FT_UID);if(!is_string($raw))throw new RuntimeException('IMAP attachment unavailable');if(strlen($raw)>3000000){$rejected++;continue;}$b=match((int)$part->encoding){3=>base64_decode($raw,true),4=>quoted_printable_decode($raw),0,1,2=>$raw,default=>false};$a=is_string($b)?d173_attachment(imap_utf8($name),$b):null;if(!$a||$total+strlen($b)>5242880){$rejected++;continue;}$total+=strlen($b);$attachments[]=$a;}
 if($text===''&&!$attachments&&!$rejected)return 0;if($text==='')$text='Ответ по электронной почте.';if($rejected)$text.="\nНекоторые вложения не импортированы (формат или лимит). Загрузите их в личном кабинете.";
 $latest=imap_status($box,$mailbox,SA_UIDVALIDITY);if(!$latest||(int)$latest->uidvalidity!==(int)$status->uidvalidity)throw new RuntimeException('IMAP UIDVALIDITY changed');$pdo=db();$paths=[];$oldEV=$EVQ;$pdo->beginTransaction();try{if(q('INSERT IGNORE INTO settings(k,v) VALUES(?,?)',[$key,(string)time()])->rowCount()!==1){$pdo->rollBack();return 0;}$t=one('SELECT t.id,t.uid,t.st FROM tickets t JOIN users u ON u.id=t.uid WHERE t.id=? AND t.mto IS NULL AND u.email=? AND u.verified=1 AND u.status="on" AND u.role="c" FOR UPDATE',[$tid,$from]);if(!$t){$pdo->rollBack();return 0;}
 q('INSERT INTO messages(tid,w,uid,body,t) VALUES(?,"c",?,?,?)',[$tid,$t['uid'],$text,time()]);$mid=(int)$pdo->lastInsertId();$dir=__DIR__.'/uploads';if($attachments&&(!is_dir($dir)||is_link($dir)||!is_writable($dir)))throw new RuntimeException('Каталог вложений недоступен');foreach($attachments as $a){$sn=bin2hex(random_bytes(16)).'.dat';$path=$dir.'/'.$sn;$fp=fopen($path,'xb');if(!$fp)throw new RuntimeException('Запись вложения недоступна');$paths[]=$path;try{if(fwrite($fp,$a['bytes'])!==strlen($a['bytes']))throw new RuntimeException('Неполная запись вложения');}finally{fclose($fp);}q('INSERT INTO files(mid,name,stored,size) VALUES(?,?,?,?)',[$mid,$a['name'],$sn,strlen($a['bytes'])]);}if(in_array($t['st'],['waiting','resolved'],true))setst($tid,'open');hist($tid,'Получен защищённый ответ по почте');recalc($tid);ev($tid,'client_reply',['text'=>mb_substr($text,0,1500)]);ev_flush();$pdo->commit();return 1;
 }catch(Throwable $e){if($pdo->inTransaction()){$pdo->rollBack();foreach($paths as $path)@unlink($path);} $EVQ=$oldEV;throw $e;}}

function rc6_fetch_inbox_impl(){global $C;$h=cfg('i_host');if(!$h)return 'Входящая почта не настроена';if(!function_exists('imap_open'))return 'На сервере нет расширения PHP imap';
 $sec=cfg('i_sec','ssl');$fl=$sec==='ssl'?'/imap/ssl':($sec==='tls'?'/imap/tls':'/imap/notls');
 $mailbox='{'.$h.':'.(int)cfg('i_port','993').$fl.'}'.cfg('i_folder','INBOX');$secure=cfg('d173_imap','0')==='1';if($secure&&(!in_array($sec,['ssl','tls'],true)||cfg('i_create','off')!=='off'||!preg_match('/^[A-Za-z0-9.-]+$/D',$h)||(int)cfg('i_port','993')<1||(int)cfg('i_port','993')>65535||preg_match('/[{}\x00-\x1f]/',cfg('i_folder','INBOX'))))return 'Защищённые ответы требуют TLS и запрета создания заявок из писем';$box=@imap_open($mailbox,cfg('i_user'),dec(cfg('i_pass')),0,1);if(!$box)return 'IMAP: '.imap_last_error();
 $n=0;$secureErrors=0;try{$validity=0;if($secure){$initial=imap_status($box,$mailbox,SA_UIDVALIDITY);$validity=(int)($initial->uidvalidity??0);if($validity<1)throw new RuntimeException('IMAP UIDVALIDITY unavailable');}$ids=imap_search($box,'UNSEEN',$secure?SE_UID:0)?:[];$self=array_filter([strtolower(cfg('i_user')),strtolower(cfg('m_from')),strtolower(cfg('m_user'))]);
 foreach(array_slice($ids,0,30) as $no){
  if($secure){$check=imap_status($box,$mailbox,SA_UIDVALIDITY);if(!$check||(int)($check->uidvalidity??0)!==$validity)throw new RuntimeException('IMAP UIDVALIDITY changed');}$header=$secure?imap_fetchheader($box,$no,FT_UID):imap_fetchheader($box,$no);if(!is_string($header)||$header===''){$secureErrors++;continue;}$overview=$secure?imap_fetch_overview($box,(string)$no,FT_UID):[];if($secure&&(!$overview||!isset($overview[0]->size))){$secureErrors++;continue;}$hd=$secure?imap_rfc822_parse_headers($header):imap_headerinfo($box,$no);if(!$hd){$secureErrors++;continue;}if($secure&&(!d17f_mail_size((int)$overview[0]->size)||d17f_mail_from($hd)==='')){error_log('ITK Dialog IMAP: invalid sender or message size');if(!imap_setflag_full($box,(string)$no,'\\Seen',ST_UID))$secureErrors++;continue;}$subj=isset($hd->subject)?trim(imap_utf8($hd->subject)):'';$f=$hd->from[0]??null;$from=$f?strtolower($f->mailbox.'@'.$f->host):'';$fn=($f&&!empty($f->personal))?trim(imap_utf8($f->personal)):'';
  $auto=preg_match('/^(Auto-Submitted:\s*(?!no\b)|Precedence:\s*(bulk|junk|list)|X-Autoreply|X-Autorespond|List-Id:)/im',$header)||preg_match('/(mailer-daemon|no-?reply|postmaster)/i',$from)||in_array($from,$self,true);
  if($secure){try{if(!$auto&&$from){$accepted=d173_imap_import($box,$mailbox,$no,$from,$subj,$validity);$n+=$accepted;if(!$accepted)error_log('ITK Dialog IMAP: message not imported (invalid/expired token, no eligible content, or duplicate).');}if(!imap_setflag_full($box,(string)$no,'\\Seen',ST_UID))$secureErrors++;}catch(Throwable $e){$secureErrors++;error_log('ITK Dialog IMAP: import failed; message left unread. '.get_class($e));}continue;}
  if(!$auto&&$from){
   if(preg_match('/\[#(\d+)-([a-f0-9]{6})\]/',$subj,$m)){
    if(hash_equals(substr(hash_hmac('sha256',$m[1],$C['secret']),0,6),$m[2])){
     $t=one('SELECT t.*,u.name cn,u.email ce FROM tickets t JOIN users u ON u.id=t.uid WHERE t.id=? AND t.mto IS NULL AND u.verified=1 AND u.status="on" AND u.role="c"',[(int)$m[1]]);
     if($t&&strtolower((string)$t['ce'])===$from){$x=clean_reply(mail_text($box,$no));
      if($x!==''&&!one('SELECT id FROM messages WHERE tid=? AND body=? AND t>?',[$t['id'],$x,time()-300])){
       q('INSERT INTO messages(tid,w,uid,body,t) VALUES(?,"c",?,?,?)',[$t['id'],$t['uid'],$x,time()]);
       $h2=$t['st']==='resolved'?'Клиент ответил письмом — заявка открыта повторно':($t['st']==='waiting'?'Клиент ответил письмом — заявка вернулась в очередь':'Ответ клиента получен по почте');
       if($t['st']==='waiting'||$t['st']==='resolved')setst($t['id'],'open');
       q('INSERT INTO hist(tid,txt,t) VALUES(?,?,?)',[$t['id'],$h2,time()]);recalc($t['id']);
       ev($t['id'],'client_reply',['text'=>mb_substr($x,0,1500)]);$n++;}}}
   }elseif(cfg('i_create','off')!=='off'){
    $u=one('SELECT * FROM users WHERE email=?',[$from]);
    if(!$u&&cfg('i_create')==='any')error_log('ITK Dialog: automatic account creation from unverified mail is disabled');
    if($u&&$u['role']==='c'&&$u['status']==='on'&&!empty($u['verified'])){$x=clean_reply(mail_text($box,$no));$sb=trim(preg_replace('/^((re|fwd?|отв|пересл)\s*:\s*)+/iu','',$subj));
     new_ticket((int)$u['id'],mb_substr($sb!==''?$sb:'(без темы)',0,200),$x!==''?$x:($sb!==''?$sb:'(пустое письмо)'),'normal',(string)(one('SELECT name FROM cats ORDER BY sort,id LIMIT 1')['name']??'Другое'),[]);$n++;}}}
  @imap_setflag_full($box,(string)$no,'\\Seen');}
 ev_flush();return $secureErrors?'Часть защищённых ответов IMAP не обработана; проверьте журнал PHP':$n;}finally{imap_close($box);}}
function fetch_inbox(){ $start=microtime(true);try{$r=rc6_fetch_inbox_impl();rc6_event('imap',is_int($r)?'ok':(cfg('i_host')===''?'disabled':'error'),rc6_elapsed($start));return $r;}catch(Throwable $e){rc6_event('imap','error',rc6_elapsed($start));throw $e;}}
// ---- v1.2: календарь, SLA, статусы ----
function cal(){return ['on'=>cfg('cal','0')==='1','days'=>array_map('intval',explode(',',cfg('days','1,2,3,4,5'))),'from'=>(int)cfg('from',9),'to'=>(int)cfg('to',18)];}
function lt($ts){$l=$ts+18000;return [(int)gmdate('w',$l),(int)gmdate('G',$l)+(int)gmdate('i',$l)/60+(int)gmdate('s',$l)/3600];}
function add_work($ts,$min){$c=cal();if(!$c['on'])return $ts+$min*60;$m=$min;
 for($g=0;$m>0&&$g<1500;$g++){[$d,$h]=lt($ts);$ok=in_array($d,$c['days'],true);
  if($ok&&$h>=$c['from']&&$h<$c['to']){$s=min($m,max(1,(int)round(($c['to']-$h)*60)));$ts+=$s*60;$m-=$s;}
  elseif($ok&&$h<$c['from'])$ts+=max(1,(int)round(($c['from']-$h)*60))*60;else $ts+=max(1,(int)round((24-$h)*60))*60;}
 return $ts;}
function work_min($a,$b){if($b<=$a)return 0;$c=cal();if(!$c['on'])return ($b-$a)/60;$tot=0;$ts=$a;
 for($g=0;$ts<$b&&$g<3000;$g++){[$d,$h]=lt($ts);$ok=in_array($d,$c['days'],true);
  if($ok&&$h>=$c['from']&&$h<$c['to']){$end=min($b,$ts+max(60,(int)round(($c['to']-$h)*3600)));$tot+=($end-$ts)/60;$ts=$end;}
  elseif($ok&&$h<$c['from'])$ts+=max(60,(int)round(($c['from']-$h)*3600));else $ts+=max(60,(int)round((24-$h)*3600));}
 return $tot;}
function recalc($tid){$t=one('SELECT t.*,u.oid FROM tickets t JOIN users u ON u.id=t.uid WHERE t.id=?',[(int)$tid]);if(!$t)return;
 if((int)$t['is_long_term']){q('UPDATE tickets SET due=0,d1=0,d2=0,paused=0,esc=0,sugg=0,fr=(SELECT MIN(t) FROM messages WHERE tid=? AND w="o") WHERE id=?',[$tid,$tid]);return;}
 $pct=100;if($t['oid']){$o=one('SELECT pct FROM orgs WHERE id=?',[$t['oid']]);if($o)$pct=max(10,(int)$o['pct']);}
 $p=$t['pri'];$m1=max(1,(int)round((int)cfg('sla_'.$p,['high'=>60,'normal'=>240,'low'=>480][$p])*100/$pct));$m2=max(1,(int)round(((int)$t['slr']>0?(int)$t['slr']:(int)cfg('slr_'.$p,['high'=>480,'normal'=>1440,'low'=>4320][$p]))*100/$pct));
 $cr=(int)$t['cr'];$d1=add_work($cr,$m1);
 $iv=[];$s=null;foreach(all('SELECT st,t FROM st_log WHERE tid=? ORDER BY id',[$tid]) as $r){if($r['st']==='waiting'&&$s===null)$s=(int)$r['t'];elseif($r['st']!=='waiting'&&$s!==null){$iv[]=[$s,(int)$r['t']];$s=null;}}
 $paused=$s!==null;$cur=$cr;$rem=$m2;$d2=0;$done=false;
 foreach($iv as [$a,$b]){if($a<=$cur){$cur=max($cur,$b);continue;}$w=work_min($cur,$a);if($w>=$rem){$d2=add_work($cur,$rem);$done=true;break;}$rem-=$w;$cur=$b;}
 if(!$done){if($paused){$w=work_min($cur,$s);if($w>=$rem)$d2=add_work($cur,$rem);}else $d2=add_work($cur,$rem);}
 $fr=one('SELECT MIN(t) m FROM messages WHERE tid=? AND w="o"',[$tid])['m'];$ho=$fr!==null;
 if($t['st']==='resolved'){$due=0;$dk=$ho?2:1;$paused=false;}elseif(!$ho){$due=$d1;$dk=1;$paused=false;}else{$due=$paused?0:$d2;$dk=2;}
 q('UPDATE tickets SET esc=IF(ABS(due-?)>60,0,esc),due=?,dk=?,paused=?,d1=?,d2=?,fr=? WHERE id=? AND is_long_term=0',[$due,$due,$dk,$paused?1:0,$d1,$d2,$fr,$tid]);}
// 1.7.18: общий доменный сервис публичного ответа клиента (сайт и MAX).
// Вызывающий адаптер проверяет права, блокирует заявку FOR UPDATE и владеет транзакцией.
function sd1718_src_ready(): bool {static $ok=null;if($ok===null){try{$ok=(int)one("SELECT COUNT(*) n FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='msg_src'")['n']===1;}catch(Throwable $e){$ok=false;}}return $ok;}
function sd1718_src(int $mid,string $src): void {if(in_array($src,['web','max'],true)&&sd1718_src_ready())q('INSERT IGNORE INTO msg_src(mid,src) VALUES(?,?)',[$mid,$src]);}
function sd1718_client_reply_commit(array $actor,array $t,string $x,string $src): int {
 q('INSERT INTO messages(tid,w,uid,body,t) VALUES(?,?,?,?,?)',[$t['id'],'c',$actor['id'],$x,time()]);$mid=(int)db()->lastInsertId();sd1718_src($mid,$src);
 $old=$t['st'];$ns=$old;
 if($old==='waiting'&&cfg('au_cl_open','1')==='1'){$ns='open';setst($t['id'],'open');hist($t['id'],'Клиент ответил — заявка вернулась в очередь');alog('cl_open',(int)$t['id'],'Ответ клиента: «Ждём клиента» → «В работе»');}
 ev($t['id'],'client_reply',['text'=>$x]);if($ns!==$old)ev($t['id'],'status',['old'=>$old,'new'=>$ns]);
 recalc($t['id']);return $mid;}
function setst($tid,$ns){$t=one('SELECT st FROM tickets WHERE id=?',[$tid]);if(!$t||$t['st']===$ns)return;q('UPDATE tickets SET st=?,rs=?,sugg=0,is_long_term=IF(?="long_term",1,is_long_term),long_term_at=IF(?="long_term",COALESCE(long_term_at,?),long_term_at) WHERE id=?',[$ns,$ns==='resolved'?time():null,$ns,$ns,time(),$tid]);q('INSERT INTO st_log(tid,st,t) VALUES(?,?,?)',[$tid,$ns,time()]);recalc($tid);}
function pick_asg($cat,$uid){$m=cfg('assign','balance');if($m==='off')return null;
 $u=one('SELECT oid FROM users WHERE id=?',[$uid]);if($u&&$u['oid']){$o=one('SELECT mgr FROM orgs WHERE id=?',[$u['oid']]);if($o&&$o['mgr']){$s=one('SELECT id FROM users WHERE id=? AND role<>"c" AND status="on"',[$o['mgr']]);if($s)return (int)$s['id'];}}
 if($m==='default'){$s=one('SELECT id FROM users WHERE id=? AND role<>"c" AND status="on"',[(int)cfg('au_asg_user','0')]);return $s?(int)$s['id']:null;}
 if($m==='manager')return null;
 $c=one('SELECT ops FROM cats WHERE name=?',[$cat]);$ids=($c&&$c['ops']!=='')?array_map('intval',explode(',',$c['ops'])):[];
 $sql='SELECT u.id,(SELECT COUNT(*) FROM tickets t WHERE t.asg=u.id AND t.st<>"resolved") n FROM users u WHERE u.role="o" AND u.status="on"';
 $r=$ids?one($sql.' AND u.id IN('.implode(',',$ids).') ORDER BY n,u.id LIMIT 1'):null;if(!$r)$r=one($sql.' ORDER BY n,u.id LIMIT 1');return $r?(int)$r['id']:null;}
function new_ticket($uid,$s,$d,$p,$c,$extra=[],$ty=null){$ts=time();$old=null;
 if($ty&&cfg('au_pri_on','1')==='1'&&in_array($ty['pri'],['high','normal','low'],true)&&$ty['pri']!==$p){$old=$p;$p=$ty['pri'];}
 $as=pick_asg($c,$uid);
 q('INSERT INTO tickets(subj,uid,pri,st,cat,asg,cr,extra,tid_type,ttype,slr) VALUES(?,?,?,"new",?,?,?,?,?,?,?)',[$s,$uid,$p,$c,$as,$ts,$extra?json_encode($extra,JSON_UNESCAPED_UNICODE):null,$ty?(int)$ty['id']:null,$ty?mb_substr($ty['name'],0,120):'',($ty&&(int)$ty['sla_min']>0)?(int)$ty['sla_min']:null]);$id=(int)db()->lastInsertId();
 q('INSERT INTO messages(tid,w,uid,body,t) VALUES(?,"c",?,?,?)',[$id,$uid,$d,$ts]);$mid=(int)db()->lastInsertId();
 hist($id,'Заявка создана');q('INSERT INTO st_log(tid,st,t) VALUES(?,"new",?)',[$id,$ts]);recalc($id);
 if($old!==null)alog('priority',$id,'Приоритет по типу «'.$ty['name'].'»: '.PR[$old].' → '.PR[$p]);if($as)alog('assign',$id,'Исполнитель назначен автоматически (режим: '.cfg('assign','balance').')');
 ev($id,'created',['text'=>$d]);return [$id,$mid];}
function rate_key($id,$n){global $C;return substr(hash_hmac('sha256',"rate|$id|$n",$C['secret']),0,16);}
function rate_links($id){return 'Оцените работу или откройте заявку повторно в личном кабинете: '.d17_link((int)$id);}
// ---- TOTP ----
function b32e($bin){$a='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';$b='';foreach(str_split($bin) as $c)$b.=str_pad(decbin(ord($c)),8,'0',STR_PAD_LEFT);$o='';foreach(str_split($b,5) as $x)$o.=$a[bindec(str_pad($x,5,'0'))];return $o;}
function b32d($s){$a='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';$b='';foreach(str_split(strtoupper(preg_replace('/[^A-Za-z2-7]/','',$s))) as $c)$b.=str_pad(decbin(strpos($a,$c)),5,'0',STR_PAD_LEFT);$o='';foreach(str_split($b,8) as $x)if(strlen($x)===8)$o.=chr(bindec($x));return $o;}
function totp_code($sec,$t){$h=hash_hmac('sha1',pack('N*',0).pack('N*',intdiv($t,30)),b32d($sec),true);$o=ord($h[19])&15;$n=((ord($h[$o])&127)<<24)|((ord($h[$o+1])&255)<<16)|((ord($h[$o+2])&255)<<8)|(ord($h[$o+3])&255);return str_pad((string)($n%1000000),6,'0',STR_PAD_LEFT);}
function totp_ok($sec,$code){$code=preg_replace('/\D/','',(string)$code);if(strlen($code)!==6)return false;for($i=-1;$i<=1;$i++)if(hash_equals(totp_code($sec,time()+30*$i),$code))return true;return false;}
// ---- Эскалация, сводка, хранение, копии ----
function esc_vars($t){return ['id'=>$t['id'],'subject'=>$t['subj'],'name'=>'','client'=>$t['cn'],'text'=>'Срок: '.date('d.m.Y H:i',(int)$t['due']),'link'=>link_t($t['id'])];}
function escalate(){$b=(int)cfg('esc_before','0');$a=(int)cfg('esc_after','0');$now=time();$c=0;
 if($b>0)foreach(all('SELECT id FROM tickets WHERE st<>"resolved" AND is_long_term=0 AND mto IS NULL AND paused=0 AND due>? AND due<=? AND esc<1 LIMIT 50',[$now,$now+$b*60]) as $candidate)$c+=rc1717_cron_ticket_tx((int)$candidate['id'],function($t)use($now,$b){
    $due=(int)$t['due'];if($t['st']==='resolved'||!empty($t['paused'])||$due<=$now||$due>$now+$b*60||(int)$t['esc']>=1)return false;
    $new=rc1717_cron_event_once('esc_soon',(int)$t['id'],'Срок истекает '.date('d.m H:i',$due),'d'.$due);q('UPDATE tickets SET esc=1 WHERE id=?',[$t['id']]);if($new)ev($t['id'],'due_soon',['due'=>$due]);return $new;
 });
 if($a>0)foreach(all('SELECT id FROM tickets WHERE st<>"resolved" AND is_long_term=0 AND mto IS NULL AND paused=0 AND due>0 AND due<=? AND esc<2 LIMIT 50',[$now-$a*60]) as $candidate)$c+=rc1717_cron_ticket_tx((int)$candidate['id'],function($t)use($now,$a){
    $due=(int)$t['due'];if($t['st']==='resolved'||!empty($t['paused'])||$due<=0||$due>$now-$a*60||(int)$t['esc']>=2)return false;
    $new=rc1717_cron_event_once('esc_late',(int)$t['id'],'Просрочена: срок '.date('d.m H:i',$due),'d'.$due);q('UPDATE tickets SET esc=2 WHERE id=?',[$t['id']]);if($new)ev($t['id'],'overdue',['due'=>$due]);return $new;
 });
 return $c;
}
function run_automation(){$now=time();$c=0;$m=(int)cfg('au_noreply_min','0');
 if(cfg('au_noreply_on','0')==='1'&&$m>0)foreach(all('SELECT id FROM tickets WHERE st IN("new","open") AND is_long_term=0 AND paused=0 AND mto IS NULL ORDER BY id DESC LIMIT 300') as $candidate)$c+=rc1717_cron_ticket_tx((int)$candidate['id'],function($t)use($now,$m){
    if(!in_array($t['st'],['new','open'],true)||!empty($t['paused']))return false;
    $lc=one('SELECT MAX(id) i,MAX(t) tt FROM messages WHERE tid=? AND w="c"',[$t['id']]);$lo=one('SELECT MAX(t) tt FROM messages WHERE tid=? AND w="o"',[$t['id']]);
    if(!$lc['i']||($lo['tt']&&(int)$lo['tt']>=(int)$lc['tt'])||$now-(int)$lc['tt']<$m*60)return false;$mn=(int)round(($now-(int)$lc['tt'])/60);
    if(!rc1717_cron_event_once('noreply',(int)$t['id'],'Без ответа '.$mn.' мин','m'.$lc['i']))return false;ev((int)$t['id'],'noreply',['min'=>$mn]);return true;
 });
 $d=(int)cfg('au_cl_remind_days','0');
 if(cfg('au_cl_remind_on','0')==='1'&&$d>0)foreach(all('SELECT id FROM tickets WHERE st="waiting" AND is_long_term=0 AND mto IS NULL LIMIT 300') as $candidate)$c+=rc1717_cron_ticket_tx((int)$candidate['id'],function($t)use($now,$d){
    if($t['st']!=='waiting')return false;$lo=one('SELECT MAX(id) i,MAX(t) tt FROM messages WHERE tid=? AND w="o"',[$t['id']]);if(!$lo['i']||$now-(int)$lo['tt']<$d*86400)return false;
    if(!rc1717_cron_event_once('cl_remind',(int)$t['id'],'Напоминание клиенту, ожидание '.$d.' дн.','w'.$lo['i']))return false;ev((int)$t['id'],'client_remind',[]);return true;
 });
 $s=(int)cfg('au_suggest_days','0');
 if(cfg('au_suggest_on','0')==='1'&&$s>0)foreach(all('SELECT id FROM tickets WHERE st="waiting" AND is_long_term=0 AND mto IS NULL AND sugg=0 LIMIT 300') as $candidate)$c+=rc1717_cron_ticket_tx((int)$candidate['id'],function($t)use($now,$s){
    if($t['st']!=='waiting'||!empty($t['sugg']))return false;$lo=one('SELECT MAX(id) i,MAX(t) tt FROM messages WHERE tid=? AND w<>"n"',[$t['id']]);if(!$lo['i']||$now-(int)$lo['tt']<$s*86400)return false;
    if(!rc1717_cron_event_once('suggest',(int)$t['id'],'Предложено закрыть: нет ответа '.$s.' дн.','w'.$lo['i']))return false;q('UPDATE tickets SET sugg=1 WHERE id=?',[$t['id']]);hist($t['id'],'Предложено закрыть заявку: клиент не отвечает '.$s.' дн.',0);ev((int)$t['id'],'suggest',['days'=>$s]);return true;
 });
 return $c;
}
function weekly_digest(){global $C;$to=array_filter(array_map('trim',explode(',',cfg('digest_to'))));if(!$to)return;[$d,$h]=lt(time());if($d!==(int)cfg('digest_dow','1')||$h<9||time()-(int)cfg('digest_last','0')<6*86400)return;$a=time()-7*86400;$r=one('SELECT COUNT(*) n,SUM(st="resolved") d,AVG(CASE WHEN fr>=cr THEN fr-cr END)/60 f,AVG(CASE WHEN rs>=cr THEN rs-cr END)/60 s,AVG(CASE WHEN rate BETWEEN 1 AND 5 THEN rate END) g FROM tickets WHERE cr>=? AND mto IS NULL AND is_long_term=0',[$a]);$o=one('SELECT COUNT(*) n,SUM(paused=0 AND due>0 AND due<?) o FROM tickets WHERE st<>"resolved" AND mto IS NULL AND is_long_term=0',[time()]);
 $x="За 7 дней: создано ".(int)$r['n'].", решено ".(int)$r['d'].".\nСейчас открыто: ".(int)$o['n'].", из них просрочено: ".(int)$o['o'].".\nСреднее время первого ответа: ".($r['f']!==null?round($r['f']).' мин':'—').". Среднее время решения: ".($r['s']!==null?round($r['s']/60,1).' ч':'—').". Средняя оценка: ".($r['g']!==null?round($r['g'],1):'—').".\n";
 foreach(all('SELECT u.name,COUNT(*) n,SUM(t.st="resolved") d FROM tickets t JOIN users u ON u.id=t.asg WHERE t.cr>=? AND t.mto IS NULL AND t.is_long_term=0 GROUP BY t.asg,u.name ORDER BY n DESC',[$a]) as $x2)$x.="\n".$x2['name'].': заявок '.$x2['n'].', решено '.(int)$x2['d'];
 $pdo=db();$pdo->beginTransaction();try{foreach($to as $e)notify('digest',$e,['id'=>'','subject'=>'','name'=>'','client'=>'','text'=>$x,'link'=>$C['site_url']]);setcfg('digest_last',(string)time());$pdo->commit();}catch(Throwable $e){if($pdo->inTransaction())$pdo->rollBack();throw $e;}}
// Physical automatic retention is disabled until a reviewed transactional implementation exists.
function purge_ticket($id){throw new RuntimeException('Автоматическое физическое удаление заявок отключено.');}
function purge_old(){return 0;}
function make_backup(?array &$manifest,string $work){
 $manifest=null;
 if(!class_exists('ZipArchive'))throw new RuntimeException('ZipArchive недоступен');
 $dir=rc6_private_dir();if(dirname($work)!==$dir||!preg_match('/^itk1717-work-[a-f0-9]{32}$/D',basename($work))||is_link($work)||!is_dir($work)||(fileperms($work)&0077))throw new RuntimeException('Недопустимый рабочий каталог резервирования.');
 $oldMask=umask(0077);$sql=$work.'/snapshot.sql';$zf=$work.'/snapshot.zip';$fp=null;$z=null;$ok=false;$tx=false;
 try{
  $fp=fopen($sql,'xb');if(!$fp||!chmod($sql,0600))throw new RuntimeException('Не удалось создать защищённый SQL');
  $write=function($str)use($fp){if(fwrite($fp,$str)!==strlen($str))throw new RuntimeException('Ошибка записи SQL');};
  $write("-- ИТ-Клик.Поддержка backup ".date('c')."\nSET NAMES utf8mb4;\nSET FOREIGN_KEY_CHECKS=0;\n");
  $catalog=fn()=>rc1717_backup_catalog(all('SHOW FULL TABLES'),all('SELECT TABLE_NAME,ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_TYPE="BASE TABLE"'));
  $tables=$catalog();
  db()->exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');db()->beginTransaction();$tx=true;
  foreach($tables as $tb){$cr=array_values(one("SHOW CREATE TABLE `$tb`"));$write("\nDROP TABLE IF EXISTS `$tb`;\n".$cr[1].";\n");
   // Single cursor, not OFFSET pagination with potentially unstable ordering.
   $st=q("SELECT * FROM `$tb`");$cols=null;while($r=$st->fetch()){if($cols===null)$cols=implode(',',array_map(fn($x)=>'`'.str_replace('`','``',$x).'`',array_keys($r)));$vals=implode(',',array_map(fn($v)=>$v===null?'NULL':db()->quote((string)$v),$r));$write("INSERT INTO `$tb` ($cols) VALUES ($vals);\n");}$st->closeCursor();}
  $files=all('SELECT stored,size FROM files');if(is_link(__DIR__.'/uploads'))throw new RuntimeException('Каталог вложений является ссылкой');if($catalog()!==$tables)throw new RuntimeException('Каталог таблиц изменился во время резервирования.');db()->commit();$tx=false;$write("SET FOREIGN_KEY_CHECKS=1;\n");if(!fclose($fp))throw new RuntimeException('Ошибка завершения SQL');$fp=null;
  $z=new ZipArchive;if($z->open($zf,ZipArchive::CREATE|ZipArchive::EXCL)!==true)throw new RuntimeException('Ошибка создания ZIP');
  if(!$z->addFile($sql,'database.sql'))throw new RuntimeException('Ошибка добавления SQL');$expected=[];
  foreach($files as $f){$n=(string)$f['stored'];$p=__DIR__.'/uploads/'.$n;if(!d171_stored_name($n)||is_link($p)||!is_file($p)||filesize($p)!==(int)$f['size'])throw new RuntimeException('Отсутствует или повреждено вложение');if(isset($expected[$n]))continue;$expected[$n]=hash_file('sha256',$p);if($expected[$n]===false||!$z->addFile($p,'uploads/'.$n))throw new RuntimeException('Не удалось добавить вложение');}
  // Preserve extra legacy files in uploads as well, as in RC5.1.
  foreach(glob(__DIR__.'/uploads/*.dat')?:[] as $p){$n=basename($p);if(isset($expected[$n]))continue;if(!d171_stored_name($n)||is_link($p)||!is_file($p))throw new RuntimeException('Недопустимое вложение');$expected[$n]=hash_file('sha256',$p);if($expected[$n]===false||!$z->addFile($p,'uploads/'.$n))throw new RuntimeException('Не удалось добавить вложение');}
  $restoreText="Восстанавливайте только на отдельном тестовом контуре. Импорт database.sql удаляет таблицы в выбранной БД. Затем восстановите uploads. Для согласованного снимка файлов остановите запись и cron на время копирования. Архив содержит конфиденциальные данные.\n";
  if(!$z->addFromString('RESTORE.txt',$restoreText)||!$z->close())throw new RuntimeException('Ошибка сохранения архива');$z=null;
  $expectedManifest=['database.sql'=>hash_file('sha256',$sql),'RESTORE.txt'=>hash('sha256',$restoreText)]+array_combine(array_map(fn($n)=>'uploads/'.$n,array_keys($expected)),array_values($expected));
  $actualManifest=[];$v=new ZipArchive;if($v->open($zf,ZipArchive::CHECKCONS)!==true)throw new RuntimeException('Проверка ZIP не пройдена');
  try{for($j=0;$j<$v->numFiles;$j++){$name=$v->getNameIndex($j);if(!is_string($name)||isset($actualManifest[$name]))throw new RuntimeException('Некорректный состав ZIP');$r=$v->getStream($name);if(!$r)throw new RuntimeException('Элемент ZIP не найден');$ctx=hash_init('sha256');try{hash_update_stream($ctx,$r);}finally{fclose($r);}$actualManifest[$name]=hash_final($ctx);}rc1717_backup_verify_manifest($expectedManifest,$actualManifest);}finally{$v->close();}
  if(!chmod($zf,0600))throw new RuntimeException('Не удалось защитить архив');$manifest=$expectedManifest;$ok=true;return $zf;
 }finally{if($tx&&db()->inTransaction())db()->rollBack();if(is_resource($fp))fclose($fp);if($z instanceof ZipArchive)@$z->close();@unlink($sql);if(!$ok)@unlink($zf);umask($oldMask);}
}
function auto_backup(){rc6_auto_backup();}
// ---- Миграция ----
function migrate(){$alter=['users'=>['verified TINYINT NOT NULL DEFAULT 1','vtok VARCHAR(64) NULL','vexp INT NULL','consent INT NULL','oid INT NULL','shared TINYINT NOT NULL DEFAULT 0','totp VARCHAR(255) NULL','totp_on TINYINT NOT NULL DEFAULT 0','rcodes TEXT NULL'],
 'tickets'=>['due INT NOT NULL DEFAULT 0','dk TINYINT NOT NULL DEFAULT 1','paused TINYINT NOT NULL DEFAULT 0','d1 INT NOT NULL DEFAULT 0','d2 INT NOT NULL DEFAULT 0','esc TINYINT NOT NULL DEFAULT 0','fr INT NULL','rs INT NULL','mto INT NULL',"tags VARCHAR(255) NOT NULL DEFAULT ''",'extra TEXT NULL','tid_type INT NULL',"ttype VARCHAR(120) NOT NULL DEFAULT ''",'slr INT NULL','sugg TINYINT NOT NULL DEFAULT 0'],
 'kb'=>["cat VARCHAR(60) NOT NULL DEFAULT ''",'vis TINYINT NOT NULL DEFAULT 1','tid_type INT NULL'],
 'hist'=>['vis TINYINT NOT NULL DEFAULT 1'],'tpl'=>["title VARCHAR(80) NOT NULL DEFAULT ''",'act TINYINT NOT NULL DEFAULT 1','sort INT NOT NULL DEFAULT 0']];
 foreach($alter as $tb=>$cols)foreach($cols as $c){$n=strtok($c,' ');if(!(int)one('SELECT COUNT(*) c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?',[$tb,$n])['c'])db()->exec("ALTER TABLE $tb ADD COLUMN $c");}
 if(!(int)one('SELECT COUNT(*) c FROM cats')['c'])foreach([['Доступ и пароли',['Логин в системе']],['Почта',[]],['Сертификаты',['Организация']],['Оборудование',['Инвентарный номер']],['Другое',[]]] as $i=>$c)q('INSERT INTO cats(name,fields,sort) VALUES(?,?,?)',[$c[0],json_encode($c[1],JSON_UNESCAPED_UNICODE),$i]);}
function run_schema(){foreach(array_filter(array_map('trim',explode(';',file_get_contents(__DIR__.'/schema.sql')))) as $s)db()->exec($s);migrate();migrate15();}
function backfill(){@set_time_limit(300);foreach(all('SELECT id,st,cr FROM tickets') as $t){$id=(int)$t['id'];
 if(!one('SELECT id FROM st_log WHERE tid=? LIMIT 1',[$id])){$ts=(int)$t['cr'];if($t['st']==='waiting'){$m=one('SELECT MAX(t) m FROM messages WHERE tid=? AND w<>"n"',[$id])['m'];if($m)$ts=(int)$m;}q('INSERT INTO st_log(tid,st,t) VALUES(?,?,?)',[$id,$t['st'],$ts]);}
 if($t['st']==='resolved'){$m=one('SELECT MAX(t) m FROM messages WHERE tid=?',[$id])['m'];q('UPDATE tickets SET rs=COALESCE(rs,?) WHERE id=?',[$m?:$t['cr'],$id]);}recalc($id);}}

function migrate15(){
 foreach(["CREATE TABLE IF NOT EXISTS ttypes(id INT AUTO_INCREMENT PRIMARY KEY,cat VARCHAR(60) NOT NULL,name VARCHAR(120) NOT NULL,title VARCHAR(200) NOT NULL DEFAULT '',pri VARCHAR(10) NOT NULL DEFAULT '',sla_min INT NOT NULL DEFAULT 0,fields TEXT NULL,act TINYINT NOT NULL DEFAULT 1,sort INT NOT NULL DEFAULT 0,KEY(cat)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
 "CREATE TABLE IF NOT EXISTS drafts(tid INT NOT NULL,uid INT NOT NULL,kind CHAR(1) NOT NULL,body TEXT NOT NULL,t INT NOT NULL,PRIMARY KEY(tid,uid,kind)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
 "CREATE TABLE IF NOT EXISTS tseen(uid INT NOT NULL,tid INT NOT NULL,mid INT NOT NULL DEFAULT 0,PRIMARY KEY(uid,tid)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
 "CREATE TABLE IF NOT EXISTS auto_log(id INT AUTO_INCREMENT PRIMARY KEY,t INT NOT NULL,rule VARCHAR(30) NOT NULL,tid INT NULL,detail VARCHAR(300) NOT NULL DEFAULT '',k VARCHAR(40) NULL,UNIQUE KEY(rule,tid,k),KEY(t)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"] as $q)db()->exec($q);
 if(cfg('mig15')==='1')return;
 $def=['Доступ и пароли','Почта','Сертификаты','Оборудование','Другое'];$cur=array_column(all('SELECT name FROM cats ORDER BY sort,id'),'name');$mx=(int)one('SELECT COALESCE(MAX(sort),0) m FROM cats')['m'];
 if($cur===$def){q('DELETE FROM cats');$mx=0;}
 $T=['Компьютеры и ноутбуки'=>[['Не включается компьютер','normal',[]],['Компьютер зависает или работает медленно','normal',[]]],
  'Принтеры и сканеры'=>[['Не работает принтер','normal',['Модель устройства']],['Не работает сканер','normal',['Модель устройства']]],
  'Интернет и локальная сеть'=>[['Нет доступа в интернет','high',[]],['Нет доступа к сетевой папке','normal',['Адрес сетевой папки']]],
  'Электронная подпись и сертификаты'=>[['Не работает КриптоПро','high',[]],['Не определяется электронная подпись','high',['Носитель подписи']]],
  'ViPNet и защищённые подключения'=>[['Не подключается ViPNet','high',[]]],
  'Программы и информационные системы'=>[['Не запускается программа','normal',['Название программы']],['Не открывается СУФД','high',[]]],
  'Электронная почта'=>[['Не приходят электронные письма','normal',[]],['Не отправляются электронные письма','normal',[]]],
  'Учётные записи и доступы'=>[['Сброс пароля','normal',[]],['Нужен доступ к ресурсу','normal',['Что нужно открыть']]],
  'Документы и файлы'=>[['Не открывается документ','normal',[]],['Восстановить удалённый файл','normal',['Путь к файлу']]],
  'Прочие обращения'=>[]];$i=0;
 foreach($T as $cat=>$types){q('INSERT IGNORE INTO cats(name,fields,sort) VALUES(?,?,?)',[$cat,'[]',$mx+(++$i)]);}
 if(!(int)one('SELECT COUNT(*) c FROM ttypes')['c']){$k=0;foreach($T as $cat=>$types)foreach($types as $ty)q('INSERT INTO ttypes(cat,name,title,pri,fields,act,sort) VALUES(?,?,?,?,?,1,?)',[$cat,$ty[0],$ty[0],$ty[1],json_encode($ty[2],JSON_UNESCAPED_UNICODE),++$k]);}
 q("UPDATE hist SET vis=0 WHERE txt LIKE 'Исполнитель:%' OR txt LIKE 'Теги:%' OR txt LIKE 'Связана%' OR txt LIKE 'Общее сообщение%'");
 if(cfg('au_close_allow')==='')setcfg('au_close_allow',(int)cfg('auto','0')>0?'1':'0');
 setcfg('mig15','1');}


// Opt-in admin feedback reminders, limited to recently closed, unrated tickets.
function d17_feedback_run(): int {
 if(cfg('d17_feedback','0')!=='1'||cfg('mn_evc','1')==='0'||!ev_on('closed','c'))return 0;
 $now=time();$n=0;$start=max($now-7*86400,(int)cfg('d17_feedback_since',(string)$now));
 $rows=all('SELECT t.id FROM tickets t JOIN users u ON u.id=t.uid WHERE t.st="resolved" AND t.mto IS NULL AND t.is_long_term=0 AND (t.rate IS NULL OR t.rate=0) AND t.rs>=? AND t.rs<=? AND u.status="on" AND u.verified=1 AND u.email IS NOT NULL AND u.email NOT LIKE "%@invalid.local" AND NOT EXISTS (SELECT 1 FROM auto_log a WHERE a.rule="d17feedback" AND a.tid=t.id AND a.k=CONCAT("d17fb:",t.id,":",t.rs)) AND NOT EXISTS (SELECT 1 FROM settings s WHERE s.k=CONCAT("un_",t.uid) AND (FIND_IN_SET("closed",s.v)>0 OR FIND_IN_SET("evc",s.v)>0)) ORDER BY t.rs,t.id LIMIT 50',[$start,$now-2*86400]);
 foreach($rows as $item){$pdo=db();$pdo->beginTransaction();try{
  $t=one('SELECT id,uid,st,rs,rate,mto,is_long_term FROM tickets WHERE id=? FOR UPDATE',[(int)$item['id']]);
  if(!$t||$t['st']!=='resolved'||(int)$t['is_long_term']||$t['mto']!==null||(int)$t['rate']>0||(int)$t['rs']<$start||(int)$t['rs']>$now-2*86400){$pdo->commit();continue;}
  $key='d17fb:'.$t['id'].':'.$t['rs'];
  if(one('SELECT id FROM auto_log WHERE rule="d17feedback" AND tid=? AND k=?',[$t['id'],$key])){$pdo->commit();continue;}
  $u=one('SELECT email,status,verified FROM users WHERE id=?',[(int)$t['uid']]);
  if(!$u||$u['status']!=='on'||!$u['verified']||!filter_var($u['email'],FILTER_VALIDATE_EMAIL)||in_array('closed',explode(',',cfg('un_'.$t['uid'])),true)||in_array('evc',explode(',',cfg('un_'.$t['uid'])),true)){$pdo->commit();continue;}
  $id=send_mail($u['email'],'Обратная связь по заявке №'.$t['id'],"Заявка решена. Если проблема осталась, откройте её повторно. Если решение помогло, оцените работу специалиста:\n".d17_link((int)$t['id']), (int)$t['id']);
  if(!$id){$pdo->rollBack();continue;}
  if(!alog('d17feedback',(int)$t['id'],'Запланировано письмо обратной связи',$key))throw new RuntimeException('Feedback marker not written');
  $pdo->commit();$n++;
 }catch(Throwable $e){if($pdo->inTransaction())$pdo->rollBack();throw $e;}}
 return $n;
}
