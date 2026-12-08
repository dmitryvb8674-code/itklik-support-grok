<?php
// RC6.4: separate MAX transport, settings and durable per-recipient delivery ledger.
// This module is included only by the authenticated API and authorized cron.
if (realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) { http_response_code(404); exit; }
const MX64_URL='https://platform-api2.max.ru';
const MX64_CA_FP='d26d2d0231b7c39f92cc738512ba54103519e4405d68b5bd703e9788ca8ecf31';
function mx64_get($k,$default=''){ $r=one('SELECT v FROM settings WHERE k=?',[$k]);return $r?(string)$r['v']:$default; }
function mx64_config(){return json_decode(mx64_get('mx64_config','{}'),true)?:[];}
class Mx1717Busy extends RuntimeException {}
function mx64_lock($fn){global $C;$name='itklik_max64_'.substr(hash('sha256',(string)$C['db_name']),0,32);$lock=one('SELECT GET_LOCK(?,0) ok',[$name])['ok']??null;if($lock===0||$lock==='0')throw new Mx1717Busy('MAX занят. Повторите позже.');if($lock!==1&&$lock!=='1')throw new RuntimeException('Не удалось получить блокировку MAX.');try{return $fn();}finally{q('SELECT RELEASE_LOCK(?)',[$name]);}}
function mx64_staff($id){return one('SELECT id,name FROM users WHERE id=? AND role IN ("a","o") AND status="on" AND force_pw=0 AND (?=0 OR totp_on=1)',[$id,cfg('req2fa')==='1'?1:0]);}
function mx64_ca(){
 // This is the previously provisioned Jino CA, not an arbitrary URL or a user-controlled file path.
 $home=dirname(dirname(__DIR__));$p=$home.'/max-certs/max-root-ca.pem';
 if(!is_file($p)||is_link($p)||!is_readable($p))throw new RuntimeException('Не найден сертификат MAX в ~/max-certs/max-root-ca.pem.');
 $cert=@openssl_x509_read((string)file_get_contents($p));
 if(!$cert||!hash_equals(MX64_CA_FP,strtolower((string)openssl_x509_fingerprint($cert,'sha256'))))throw new RuntimeException('Отпечаток CA MAX не совпадает.');
 return $p;
}
function mx64_token(){return dec(mx64_get('mx64_token'));}
function mx64_http($path,$token,$body=null){
 if(!preg_match('/^[A-Za-z0-9._~+\/=\-]{20,512}$/D',$token))throw new RuntimeException('Токен MAX не настроен или имеет неверный формат.');
 if(!function_exists('curl_init'))throw new RuntimeException('PHP cURL недоступен.');
 $ca=mx64_ca();$h=curl_init(MX64_URL.$path);
 $options=[CURLOPT_RETURNTRANSFER=>true,CURLOPT_FOLLOWLOCATION=>false,CURLOPT_CONNECTTIMEOUT=>3,CURLOPT_TIMEOUT=>6,CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,CURLOPT_CAINFO=>$ca,CURLOPT_HTTPHEADER=>['Authorization: '.$token,'Content-Type: application/json'],CURLOPT_PROTOCOLS=>CURLPROTO_HTTPS];
 if($body!==null){$options[CURLOPT_POST]=true;$options[CURLOPT_POSTFIELDS]=json_encode($body,JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR);}
 try{curl_setopt_array($h,$options);$r=curl_exec($h);$code=(int)curl_getinfo($h,CURLINFO_HTTP_CODE);$err=curl_errno($h);}finally{curl_close($h);}
 $j=is_string($r)?json_decode($r,true):null;
 return ['http'=>$code,'errno'=>$err,'data'=>is_array($j)?$j:[]];
}
function mx64_delivery_result($r){$result=mx1717_delivery_decision($r,1);if($result['status']==='sent')return ['ok'=>true,'reason'=>'accepted'];return ['ok'=>false,'reason'=>$result['status']==='unknown'?'Доставка не подтверждена':(!empty($r['errno'])?'curl '.(int)$r['errno']:'HTTP '.(int)($r['http']??0))];}
// RC2: one short label, a verified configured HTTPS destination, plain text.
function mx176_link_payload(string $text,string $label,string $route):array{
 $base=rtrim((string)($GLOBALS['C']['site_url']??''),'/');$p=parse_url($base);
 if(!is_array($p)||($p['scheme']??'')!=='https'||empty($p['host'])||isset($p['user'])||isset($p['pass'])||isset($p['query'])||isset($p['fragment'])||preg_match('/[\x00-\x20\x7f\\\\]/',$base))throw new RuntimeException('Некорректный HTTPS адрес приложения');
 if(!preg_match('/^(?:organizer(?:\?task=[1-9][0-9]{0,14})?|t-[1-9][0-9]{0,14}|users)$/D',$route))throw new RuntimeException('Некорректная ссылка');
 if(preg_match('//u',$text)!==1||strlen($text)>12000||preg_match_all('/./us',$text)>4000)throw new RuntimeException('Некорректная длина уведомления');
 return ['text'=>$text,'attachments'=>[['type'=>'inline_keyboard','payload'=>['buttons'=>[[['type'=>'link','text'=>$label,'url'=>$base.'/#'.$route]]]]]]];
}
function mx64_message($kind,$tid,$priority='normal'){
 if($kind==='registration')return mx176_link_payload("🔔 Новый пользователь зарегистрировался\nНомер пользователя: ".(int)$tid,'Перейти к пользователям','users');
 $txt=$kind==='reply'?'Новый ответ клиента':'Новая заявка';$pri=['high'=>'Высокий','normal'=>'Обычный','low'=>'Низкий'][$priority]??'Обычный';
 // Default summary contains no subject, correspondence, contacts or file attachments.
 return mx176_link_payload("🔔 $txt №".(int)$tid."\nПриоритет: $pri",'Открыть заявку','t-'.(int)$tid);
}
// Full description is opt-in per authorized recipient; never fetch internal notes or files.
function mx174_parts(array $ticket): array {
 $text='Тема: '.(string)$ticket['subj']."\n\n".(string)$ticket['body'];
 if(preg_match_all('/[\s\S]{1,1700}/u',$text,$m)===false)throw new RuntimeException('Invalid description UTF-8');
 return $m[0];
}
function mx174_payloads(array $r,array $e): array {
 $base=mx64_message($e['kind'],$e['tid'],$e['pri']);
 if($e['kind']==='registration'){$old=json_decode((string)($e['ledger']??''),true)?:[];if(!empty($old['reg']))$base['text']=mx176_registration_text((int)$e['tid'],$old['reg']);}
 if($e['kind']!=='new'||empty($r['full'])){if(in_array($e['kind'],['new','reply'],true)){$label=$e['kind']==='reply'?'💬 Новый ответ клиента':'🔔 Новая заявка';$pri=['high'=>'Высокий','normal'=>'Обычный','low'=>'Низкий'][$e['pri']]??'Обычный';$base=mx176_link_payload($label.' №'.(int)$e['tid']."\n\nПриоритет: ".$pri,'Открыть заявку','t-'.(int)$e['tid']);}return [$base];}
 $t=one("SELECT t.subj,(SELECT m.body FROM messages m WHERE m.tid=t.id AND m.w='c' ORDER BY m.id LIMIT 1) body FROM tickets t WHERE t.id=? AND t.mto IS NULL",[(int)$e['tid']]);
 if(!$t||$t['body']===null)throw new RuntimeException('Original description unavailable');
 $chunks=mx174_parts($t);$n=count($chunks);$out=[];
 foreach($chunks as $i=>$text){$part=$base;$part['text']='🔔 Новая заявка №'.(int)$e['tid'].($n>1?' · '.($i+1).'/'.$n:'')."\nПриоритет: ".(['high'=>'Высокий','normal'=>'Обычный','low'=>'Низкий'][$e['pri']]??'Обычный')."\n\n".$text;$out[]=$part;}
 return $out;
}
function mx64_send($recipient,$body,$transport=null){if(!preg_match('/^[1-9][0-9]{0,18}$/D',(string)$recipient))throw new RuntimeException('Неверный ID MAX.');$transport=$transport??'mx64_http';return mx64_delivery_result($transport('/messages?user_id='.rawurlencode((string)$recipient).'&disable_link_preview=true',mx64_token(),$body));}
function mx64_state(){
 $c=mx64_config();$staff=all('SELECT id,name FROM users WHERE role IN ("a","o") AND status="on" ORDER BY name,id');
 $log=[];foreach(all("SELECT k,v FROM settings WHERE LEFT(k,6)='mx64e_' ORDER BY CAST(JSON_UNQUOTE(JSON_EXTRACT(IF(JSON_VALID(v),v,'{}'),'$.at')) AS UNSIGNED) DESC LIMIT 100") as $row){$v=json_decode($row['v'],true);if(is_array($v))$log[]=$v;}
 return ['enabled'=>!empty($c['enabled']),'rows'=>array_values($c['rows']??[]),'staff'=>$staff,'token_set'=>mx64_get('mx64_token')!=='','log'=>$log,'last'=>json_decode(mx64_get('mx64_last','{}'),true)?:[]];
}
function mx64_save($in){return mx64_lock(function()use($in){
 $old=mx64_config();$baseT=(int)one('SELECT COALESCE(MAX(id),0) n FROM tickets')['n'];$baseM=(int)one('SELECT COALESCE(MAX(id),0) n FROM messages')['n'];$prev=[];foreach($old['rows']??[] as $r)$prev[(int)$r['uid']]=$r;
 $rows=$in['rows']??[];if(!is_array($rows)||count($rows)>10)throw new RuntimeException('Допускается до 10 получателей.');$seen=[];$ids=[];$out=[];$enabled=!empty($in['enabled']);
 $token=trim((string)($in['token']??''));if($token!==''&&!preg_match('/^[A-Za-z0-9._~+\/=\-]{20,512}$/D',$token))throw new RuntimeException('Неверный формат токена.');
 foreach($rows as $r){$uid=(int)($r['uid']??0);$id=trim((string)($r['recipient']??''));if($id==='')continue;
  if(!mx64_staff($uid)||!preg_match('/^[1-9][0-9]{0,18}$/D',$id)||isset($seen[$uid])||isset($ids[$id]))throw new RuntimeException('Проверьте активных сотрудников, уникальность и ID MAX.');
  $seen[$uid]=true;$ids[$id]=true;$p=$prev[$uid]??[]; $reg=!empty($r['registration']);$same=($p['recipient']??'')===$id&&(!$enabled||!empty($old['enabled']))&&(!empty($p['new'])===!empty($r['new']))&&(!empty($p['reply'])===!empty($r['reply']));
  $out[]=['uid'=>$uid,'recipient'=>$id,'new'=>!empty($r['new']),'full'=>!empty($r['new'])&&!empty($r['full']),'reply'=>!empty($r['reply']),'registration'=>$reg,'reg_gen'=>($reg&&!empty($p['registration'])&&($p['recipient']??'')===$id&&!empty($old['enabled'])&&$enabled)?($p['reg_gen']??bin2hex(random_bytes(5))):bin2hex(random_bytes(5)),'start'=>$same?(int)($p['start']??time()):time(),'base_t'=>$same?(int)($p['base_t']??0):$baseT,'base_m'=>$same?(int)($p['base_m']??0):$baseM,'gen'=>$same?($p['gen']??bin2hex(random_bytes(5))):bin2hex(random_bytes(5))];
 }
 if($enabled&&(!$out||($token===''&&mx64_get('mx64_token')==='')))throw new RuntimeException('Для включения нужны токен и получатель.');
 if($enabled)mx64_ca();$db=db();$db->beginTransaction();try{if($token!=='')setcfg('mx64_token',enc($token));setcfg('mx64_config',json_encode(['enabled'=>$enabled,'rows'=>$out],JSON_THROW_ON_ERROR));audit('Настройки MAX','Получателей: '.count($out));$db->commit();}catch(Throwable $e){if($db->inTransaction())$db->rollBack();throw $e;}return ['ok'=>1];
 });}
// Registration metadata contains counts/IDs only, never credentials or contact details.
function mx176_registration_text(int $id,array $reg=[]): string {
 $kind=$reg['source']??'self';$count=max(1,(int)($reg['count']??1));$skip=max(0,(int)($reg['skipped']??0));
 if($kind==='bulk')return "👥 Массовая регистрация пользователей\nСоздано: $count\nПропущено дубликатов: $skip";
 $source=$kind==='admin'?'Создание администратором':'Самостоятельная регистрация';
 return "🔔 Новый пользователь\nНомер пользователя: $id\nСпособ: $source";
}
function mx176_registration_notice(int $id,string $source='self',int $count=1,int $skipped=0,array $ids=[],array $duplicates=[]): void {
 if($id<=0||$count<=0)return;
 $reg=['source'=>$source,'count'=>$count,'skipped'=>$skipped];
 mx64_enqueue_registration($id,$reg);
 if(cfg('mx176_reg_email','1')!=='1')return;
 $summary=mx176_registration_text($id,$reg)."\n";
 $ids=$ids?:[$id];$ids=array_slice(array_values(array_unique(array_filter(array_map('intval',$ids),fn($x)=>$x>0))),0,100);
 $roles=['a'=>'Администратор','o'=>'Исполнитель','c'=>'Клиент'];$states=['on'=>'Активен','blocked'=>'Заблокирован','del'=>'Удалён'];
 $clean=fn($v)=>preg_replace('/[\r\n\t]+/u',' ',(string)$v);
 $parts=[];$part='';$rows=$ids?all('SELECT id,name,login,email,org,role,status,t FROM users WHERE id IN ('.implode(',',array_fill(0,count($ids),'?')).') ORDER BY id',$ids):[];
 foreach($rows as $u){$line="Пользователь: ".$clean($u['name'])."\nЛогин: ".$clean($u['login']?:$u['email'])."\nEmail: ".$clean($u['email']?:'Не указан')."\nОрганизация: ".$clean($u['org']?:'Не указана')."\nРоль: ".($roles[$u['role']]??'—')."\nСтатус: ".($states[$u['status']]??'—')."\nДата: ".date('d.m.Y H:i',(int)$u['t'])."\n\n";
 if(strlen($part)+strlen($line)>24000&&$part!==''){$parts[]=$part;$part='';}$part.=$line;}
 if($part!==''||!$parts)$parts[]=$part;
 if($duplicates){$d="Пропущены (дубликаты): ".implode('; ',array_map($clean,array_slice($duplicates,0,100)))."\n";if(strlen($d)+strlen($parts[count($parts)-1])>24000)$parts[]=$d;else $parts[count($parts)-1].=$d;}
 $tail="Регистратор: ".$clean($GLOBALS['me']['name']??($source==='self'?'Самостоятельно':'Администратор'))."\n".rtrim($GLOBALS['C']['site_url'],'/').'/#users';
 $subject=$source==='bulk'?'Массовая регистрация пользователей':'Регистрация нового пользователя';
 foreach(all("SELECT DISTINCT email FROM users WHERE role='a' AND status='on' AND verified=1 AND force_pw=0 AND email IS NOT NULL AND (?=0 OR totp_on=1)",[cfg('req2fa')==='1'?1:0]) as $u)foreach($parts as $i=>$part)send_mail($u['email'],$subject.(count($parts)>1?' ('.($i+1).'/'.count($parts).')':''),$summary."Список зарегистрированных пользователей:\n".$part.$tail);
}
// All successful user-creation paths call this inside their transaction.
function mx64_enqueue_registration(int $id,array $reg=[]): void {
 $raw=one('SELECT v FROM settings WHERE k=? FOR UPDATE',['mx64_config']);$c=json_decode((string)($raw['v']??'{}'),true)?:[];if(empty($c['enabled']))return;
 foreach($c['rows']??[] as $r){if(empty($r['registration'])||!preg_match('/^[a-f0-9]{10}$/D',(string)($r['reg_gen']??'')))continue;
  $uid=(int)$r['uid'];if(!mx64_staff($uid))continue;
  $key='mx64e_'.$uid.'_'.$r['reg_gen'].'_u'.$id;
  $v=['uid'=>$uid,'tid'=>$id,'kind'=>'registration','status'=>'retry','tries'=>0,'at'=>time(),'next'=>0,'reason'=>'queued','reg'=>$reg];
  q('INSERT INTO settings(k,v) VALUES(?,?) ON DUPLICATE KEY UPDATE k=k',[$key,json_encode($v,JSON_THROW_ON_ERROR)]);
 }
}
function mx64_candidates($r,$now){
 $start=max((int)$r['start'],$now-7*86400);$prefix='mx64e_'.$r['uid'].'_'.$r['gen'].'_';$res=[];
 $ready="(s.k IS NULL OR (JSON_UNQUOTE(JSON_EXTRACT(IF(JSON_VALID(s.v),s.v,'{}'),'$.status'))='retry' AND CAST(JSON_UNQUOTE(JSON_EXTRACT(IF(JSON_VALID(s.v),s.v,'{}'),'$.next')) AS UNSIGNED)<=?))";
 if(!empty($r['new']))foreach(all("SELECT t.id eid,t.id tid,t.pri,t.cr ts,s.v ledger FROM tickets t LEFT JOIN settings s ON s.k=CONCAT(?,'t',t.id) WHERE t.cr>=? AND t.id>? AND t.mto IS NULL AND $ready ORDER BY t.id LIMIT 5",[$prefix,$start,(int)($r['base_t']??0),$now]) as $x)$res[]=$x+['kind'=>'new','key'=>$prefix.'t'.$x['eid']];
 if(!empty($r['reply']))foreach(all("SELECT m.id eid,m.tid,t.pri,m.t ts,s.v ledger FROM messages m JOIN tickets t ON t.id=m.tid LEFT JOIN settings s ON s.k=CONCAT(?,'m',m.id) WHERE m.t>=? AND m.id>? AND m.w='c' AND t.mto IS NULL AND EXISTS (SELECT 1 FROM messages p WHERE p.tid=m.tid AND p.w='c' AND p.id<m.id) AND $ready ORDER BY m.id LIMIT 5",[$prefix,$start,(int)($r['base_m']??0),$now]) as $x)$res[]=$x+['kind'=>'reply','key'=>$prefix.'m'.$x['eid']];
 if(!empty($r['registration'])&&preg_match('/^[a-f0-9]{10}$/D',(string)($r['reg_gen']??''))){
  $p='mx64e_'.$r['uid'].'_'.$r['reg_gen'].'_u';
  foreach(all("SELECT s.k,s.v ledger FROM settings s WHERE LEFT(s.k,?)=? AND JSON_UNQUOTE(JSON_EXTRACT(IF(JSON_VALID(s.v),s.v,'{}'),'$.status'))='retry' AND CAST(JSON_UNQUOTE(JSON_EXTRACT(IF(JSON_VALID(s.v),s.v,'{}'),'$.next')) AS UNSIGNED)<=? ORDER BY CAST(JSON_UNQUOTE(JSON_EXTRACT(IF(JSON_VALID(s.v),s.v,'{}'),'$.at')) AS UNSIGNED),s.k LIMIT 5",[strlen($p),$p,$now]) as $x){$v=json_decode($x['ledger'],true);$id=(int)($v['tid']??0);if($id>0&&($v['kind']??'')==='registration')$res[]=$x+['eid'=>$id,'tid'=>$id,'pri'=>'normal','ts'=>(int)$v['at'],'kind'=>'registration','key'=>$x['k']];}
 }
 usort($res,fn($a,$b)=>[(int)$a['ts'],$a['kind']==='new'?0:1,(int)$a['eid']]<=>[(int)$b['ts'],$b['kind']==='new'?0:1,(int)$b['eid']]);return $res;
}
function mx1717_delivery_decision(array $r,int $tries): array {
    $http=(int)($r['http']??0);$data=$r['data']??null;
    if(!empty($r['errno'])||$http===0)return ['status'=>'unknown','reason'=>'transport_uncertain'];
    if($http>=200&&$http<300){
        $mid=is_array($data)?($data['message']['body']['mid']??null):null;
        if(is_string($mid)&&trim($mid)!==''&&strlen($mid)<=160&&($data['success']??true)!==false)return ['status'=>'sent','reason'=>'accepted','mid'=>$mid];
        return ['status'=>'unknown','reason'=>'response_uncertain'];
    }
    if($http===429)return ['status'=>$tries<5?'retry':'error','reason'=>'rate_limit'];
    if(in_array($http,[400,401,403,404,405,413,415,422],true))return ['status'=>'error','reason'=>'http_'.$http];
    return ['status'=>'unknown','reason'=>'remote_uncertain'];
}
function mx1717_retry_safe(array $old): bool {
    return ($old['status']??null)==='retry'&&in_array($old['reason']??null,['queued','next_part','rate_limit','HTTP 429'],true);
}
function mx64_attempt($r,$e,$transport=null,?callable $payloadFactory=null,?callable $tokenFactory=null){
    $raw=$e['ledger']??null;$old=is_string($raw)&&$raw!==''?json_decode($raw,true):null;
    $hasLedger=$raw!==null;$valid=is_array($old);$old=$valid?$old:[];
    if($valid&&in_array($old['status']??null,['sent','error','unknown'],true))return $old;
    $tries=max(0,(int)($old['tries']??0))+1;$now=time();$part=max(0,(int)($old['part']??0));
    $v=['uid'=>(int)$r['uid'],'tid'=>(int)$e['tid'],'kind'=>$e['kind'],'status'=>'error','tries'=>$tries,'at'=>$now,'next'=>0,'reason'=>'preflight','part'=>$part,'digest'=>$old['digest']??null];
    if(isset($old['reg'])&&is_array($old['reg']))$v['reg']=$old['reg'];
    $save=function()use($e,&$v){setcfg($e['key'],json_encode($v,JSON_THROW_ON_ERROR));return $v;};
    if($hasLedger&&(!$valid||!mx1717_retry_safe($old))){$v['status']='unknown';$v['reason']='prior_delivery_uncertain';$v['tries']=max(0,(int)($old['tries']??0));return $save();}
    if($tries>5){$v['reason']='retry_limit';return $save();}
    try{
        $parts=($payloadFactory??'mx174_payloads')($r,$e);$digest=hash('sha256',json_encode($parts,JSON_THROW_ON_ERROR|JSON_UNESCAPED_UNICODE));
        if(!isset($parts[$part])||($part>0&&!hash_equals((string)($old['digest']??''),$digest))){$v['reason']='description_changed_or_disabled';return $save();}
        $recipient=(string)($r['recipient']??'');if(!preg_match('/^[1-9][0-9]{0,18}$/D',$recipient))throw new RuntimeException('Invalid recipient');
        $token=($tokenFactory??'mx64_token')();$transport=$transport??'mx64_http';$v['digest']=$digest;$v['parts']=count($parts);
    }catch(Throwable $ex){$v['reason']='preflight_failed';return $save();}
    // Durable marker is written before dispatch. Never turn an ambiguous outcome into a retry.
    $v['status']='sending';$v['reason']='in_progress';$save();
    try{$result=mx1717_delivery_decision($transport('/messages?user_id='.rawurlencode($recipient).'&disable_link_preview=true',$token,$parts[$part]),$tries);}
    catch(Throwable $ex){$result=['status'=>'unknown','reason'=>'transport_uncertain'];}
    $v['status']=$result['status'];$v['reason']=$result['reason'];
    if(isset($result['mid']))$v['mid']=$result['mid'];
    if($v['status']==='sent'&&$part+1<$v['parts']){$v['part']=$part+1;$v['tries']=0;$v['status']='retry';$v['reason']='next_part';$v['next']=$now;}
    elseif($v['status']==='retry')$v['next']=$now+min(3600,60*2**min(6,$tries-1));
    return $save();
}
function mx1717_organizer_current(array $r,?array $task,array $prefs,int $now): bool {
    if(empty($prefs['max_on'])||(int)$r['scheduled_at']<$now-86400)return false;
    $kind=$r['kind'];
    if($kind==='digest')return !$r['task_id']&&!empty($prefs['digest_on']);
    if(!$r['task_id']||!$task||$task['status']!=='open'||(int)$task['revision']!==(int)$r['revision'])return false;
    if($kind==='manual')return true;
    if($kind==='reminder')return !empty($task['max_notify']);
    return $kind==='overdue'&&!empty($prefs['overdue_on'])&&$task['due_at']!==null&&(int)$task['due_at']<$now;
}
function mx1717_organizer_dispatch(array $r,string $recipient,?callable $lock=null,?callable $transport=null,?callable $tokenFactory=null): string {
    return ($lock??'mx64_lock')(function()use($r,$recipient,$transport,$tokenFactory){
        $id=(int)$r['id'];$uid=(int)$r['owner_id'];$now=time();
        if(!q("UPDATE org1716_outbox SET status='sending',attempts=attempts+1,lease_until=? WHERE id=? AND status='queued' AND next_attempt<=?",[$now+60,$id,$now])->rowCount())return 'skipped';
        $status='failed';$reason='preflight_failed';$mid=null;$next=$now;$attempted=false;
        try{
            org1716_tx($uid,function()use($r,$uid,$recipient,$transport,$tokenFactory,&$status,&$reason,&$mid,&$next,&$attempted){
                $now=time();$p=org1716_prefs($uid);$task=$r['task_id']?one('SELECT * FROM org1716_tasks WHERE id=? AND owner_id=?',[$r['task_id'],$uid]):null;
                if(org1716_recipient($uid)!==$recipient||!mx1717_organizer_current($r,$task?:null,$p,$now)){$status='cancelled';$reason='not_current';return;}
                $until=$r['kind']==='manual'?$now:org1716_quiet_until($now,$p);
                if($until>$now){$status='queued';$reason='quiet_hours';$next=$until;return;}
                $body=org1716_payload($r,$task?:null,$p);$token=($tokenFactory??'mx64_token')();$attempted=true;
                $result=mx1717_delivery_decision(($transport??'mx64_http')('/messages?user_id='.rawurlencode($recipient).'&disable_link_preview=true',$token,$body),(int)$r['attempts']+1);
                $status=['sent'=>'sent','retry'=>'queued','error'=>'failed','unknown'=>'unknown'][$result['status']];$reason=$result['reason'];$mid=$result['mid']??null;
                if($status==='queued')$next=$now+60*2**min(6,(int)$r['attempts']);
            });
        }catch(Throwable $e){$status=$attempted?'unknown':'failed';$reason=$attempted?'transport_uncertain':'preflight_failed';$mid=null;}
        if(q("UPDATE org1716_outbox SET status=?,reason=?,provider_mid=?,sent_at=?,next_attempt=?,lease_until=0,attempts=GREATEST(0,attempts-?) WHERE id=? AND status='sending'",[$status,$reason,$mid,$status==='sent'?time():null,$next,$attempted?0:1,$id])->rowCount()!==1)throw new RuntimeException('MAX organizer final state unconfirmed');
        return $status;
    });
}
function mx64_run(){
 return mx64_lock(function(){ $now=time();
 $recovered=q("UPDATE settings SET v=JSON_SET(v,'$.status','unknown','$.reason','interrupted_delivery','$.next',0,'$.at',?) WHERE LEFT(k,6)='mx64e_' AND JSON_UNQUOTE(JSON_EXTRACT(IF(JSON_VALID(v),v,'{}'),'$.status'))='sending'",[$now])->rowCount();
 $c=mx64_config();if(empty($c['enabled']))return ['processed'=>0,'unknown'=>$recovered,'errors'=>0];$deadline=microtime(true)+18;$rows=$c['rows']??[];$n=count($rows);if(!$n)return ['processed'=>0,'unknown'=>$recovered,'errors'=>0];
 $offset=(int)mx64_get('mx64_offset','0')%$n;$count=0;$failed=0;$pending=0;$sent=0;$unknown=$recovered;$visited=0;
 for($i=0;$i<$n&&$count<3&&microtime(true)<$deadline;$i++){$visited++;$r=$rows[($offset+$i)%$n];if(!mx64_staff((int)$r['uid']))continue;$events=mx64_candidates($r,$now);if(!$events)continue;$v=mx64_attempt($r,$events[0]);$count++;switch($v['status']){case 'sent':$sent++;break;case 'retry':$pending++;break;case 'unknown':$unknown++;break;default:$failed++;}}
 setcfg('mx64_offset',(string)(($offset+max(1,$visited))%$n));$summary=['at'=>time(),'processed'=>$count,'failed'=>$failed,'sent'=>$sent,'pending'=>$pending,'unknown'=>$unknown,'errors'=>$failed];setcfg('mx64_last',json_encode($summary,JSON_THROW_ON_ERROR));
 q("DELETE FROM settings WHERE LEFT(k,6)='mx64e_' AND (JSON_UNQUOTE(JSON_EXTRACT(IF(JSON_VALID(v),v,'{}'),'$.kind'))<>'registration' OR JSON_UNQUOTE(JSON_EXTRACT(IF(JSON_VALID(v),v,'{}'),'$.status'))<>'retry') AND CAST(JSON_UNQUOTE(JSON_EXTRACT(IF(JSON_VALID(v),v,'{}'),'$.at')) AS UNSIGNED)<?",[$now-14*86400]);
 return $summary;
 });
}
function mx64_badge($uid){$r=one("SELECT COUNT(*) n,COALESCE(SUM(t.pri='high'),0) high,COALESCE(MAX(t.id),0) newest FROM tickets t WHERE t.st='new' AND t.mto IS NULL AND NOT EXISTS (SELECT 1 FROM tseen s WHERE s.uid=? AND s.tid=t.id)",[$uid]);return ['count'=>(int)$r['n'],'high'=>(int)$r['high'],'newest'=>(int)$r['newest']];}
