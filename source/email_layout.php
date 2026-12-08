<?php
/** ИТ-Клик.Поддержка: безопасный HTML-email + text/plain fallback; без БД и внешних зависимостей. */
function itklik_email_escape($v): string {return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');}
function itklik_email_color($v, $fallback='#0C9992'): string {
    return preg_match('/^#[0-9a-fA-F]{6}$/D', (string)$v) ? strtoupper((string)$v) : $fallback;
}
function itklik_email_safe_url($url, $base): string {
    if(!is_string($url) || strlen($url)>2048) return '';
    $a=parse_url($url);$b=parse_url($base);
    if(!$a||!$b||strtolower($a['scheme']??'')!=='https'||strtolower($a['host']??'')!==strtolower($b['host']??''))return '';
    if(isset($a['user'])||isset($a['pass'])||($a['port']??443)!==($b['port']??443))return '';
    return $url;
}
// Keep signed destinations intact; show concise labels rather than raw tokens.
function itklik_email_link_label(string $url,string $site): string {
 $u=parse_url($url);$q=[];parse_str($u['query']??'',$q);$path=$u['path']??'';
 if(str_ends_with($path,'/api.php')&&(($q['a']??null)==='dialog_link'||isset($q['l'])))return 'Открыть заявку';
 if(preg_match('/^t-[0-9]+$/D',$u['fragment']??''))return 'Открыть заявку №'.substr($u['fragment'],2);
 if(isset($q['reset']))return 'Восстановить пароль';if(isset($q['verify']))return 'Подтвердить регистрацию';
 if(($u['fragment']??'')==='users')return 'Перейти к пользователям';if(($u['fragment']??'')==='support')return 'Портал поддержки';
 if(rtrim($url,'/')===rtrim($site,'/'))return 'Личный кабинет';return 'Открыть ссылку в личном кабинете';
}
function itklik_email_linkify($v,$site): string {
    $p=preg_split('~(https://[^\\s<>"\\x27]+)~u',(string)$v,-1,PREG_SPLIT_DELIM_CAPTURE);
    if($p===false)return itklik_email_escape($v);
    $o='';foreach($p as $i=>$part){
      $safe=$i%2?itklik_email_safe_url($part,$site):'';
      $o.=$safe?'<a href="'.itklik_email_escape($safe).'" style="color:#007F7A;text-decoration:underline;word-break:break-word">'.itklik_email_escape(itklik_email_link_label($safe,$site)).'</a>':itklik_email_escape($part);
    }return nl2br($o,false);
}
function itklik_email_html(string $subject,string $plain,array $opts=[]): string {
    $site=$opts['site']??'https://sd.itklik.ru';
    $color=itklik_email_color($opts['accent']??'#0C9992');
    $brand=trim((string)($opts['brand']??'IT-клик.Поддержка')) ?: 'IT-клик.Поддержка';
    $footer=trim((string)($opts['footer']??'Служба технической поддержки')) ?: 'Служба технической поддержки';
    $ticket=($opts['ticket']??0)>0?(int)$opts['ticket']:0;
    $url='';if($ticket){$url=itklik_email_safe_url($opts['ticket_url']??'', $site);if(!$url)$url=itklik_email_safe_url(rtrim($site,'/').'/#t-'.$ticket,$site);}
    $visibleSubject=$ticket?preg_replace('/^\[D17-\d+-\d+-[a-f0-9]{32}\]\s*|\s*\[#\d+-[a-f0-9]+\]$/i','',$subject):$subject;$headline=itklik_email_escape($visibleSubject);$details=itklik_email_escape($opts['details']??'');
    $display=$plain;
    if($url){
      // Only remove generated standalone ticket-link lines if they lead to this exact ticket.
      $match=$opts['ticket_match']??null;
      $display=preg_replace_callback('~^[\\h]*(?:Открыть(?: заявку(?: №[0-9]+)?)?:[\\h]*)?(https://[^\\s<>"\\x27]+)[\\h]*(?:\\r?\\n|$)~mu',
        function($m)use($url,$site,$match,$ticket){$link=itklik_email_safe_url($m[1],$site);if(!$link)return $m[0];return ($link===$url||$link===rtrim($site,'/').'/#t-'.$ticket||(is_callable($match)&&$match($link,$ticket)))?'':$m[0];},$display)??$display;
    }
    $body=rc178_email_body(trim($display),$site,$ticket);$event=rc1712_email_event($visibleSubject);$eventColor=$event[1];
    $label=$ticket?'ЗАЯВКА №'.$ticket:'УВЕДОМЛЕНИЕ СЛУЖБЫ ПОДДЕРЖКИ';
    $btn=$url?'<tr><td align="center" style="padding:24px 0 4px"><a href="'.itklik_email_escape($url).'" style="background:'.$color.';color:#ffffff;display:inline-block;padding:13px 26px;border-radius:7px;text-decoration:none;font-weight:700;font-size:15px">Открыть заявку №'.$ticket.'</a></td></tr>':'';
    return '<!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'.$headline.'</title></head>'
      .'<body style="margin:0;padding:0;background:#EFF5F5;font-family:Arial,Helvetica,sans-serif;color:#173538">'
      .'<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="background:#EFF5F5"><tr><td align="center" style="padding:28px 12px">'
      .'<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="720" style="width:100%;max-width:720px;background:#ffffff;border:1px solid #DEE8E8;border-radius:12px;overflow:hidden">'
      .'<tr><td style="padding:25px 30px;background:#10373A"><table role="presentation" cellpadding="0" cellspacing="0"><tr><td style="background:'.$color.';border-radius:8px;padding:10px;color:white;font-size:16px;font-weight:700">ИТ</td><td style="padding-left:14px"><div style="color:#ffffff;font-weight:700;font-size:19px">'.itklik_email_escape($brand).'</div><div style="color:#C9E7E5;font-size:12px;padding-top:5px">IT-клик.Поддержка</div></td></tr></table></td></tr>'
      .'<tr><td style="padding:30px"><div style="font-size:11px;font-weight:bold;letter-spacing:1px;color:'.$color.'">'.itklik_email_escape($label).'</div><h1 style="font-size:22px;line-height:1.35;color:#173538;margin:11px 0 20px">'.$headline.'</h1>'
      .'<table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="margin-bottom:18px;border-left:5px solid '.$eventColor.';background:#F0F5F6"><tr><td style="padding:14px 16px;font-weight:bold;color:'.$eventColor.'">'.itklik_email_escape($event[0]).'</td></tr></table>'. $body
      .($btn!==''?'<table role="presentation" width="100%" cellpadding="0" cellspacing="0">'.$btn.'</table>':'').'<p style="margin:22px 0 0;color:#74898A;font-size:12px;line-height:1.5">Это уведомление службы поддержки. Для просмотра обращения войдите в личный кабинет. '.($ticket?'Срок действия новой ссылки — 30 дней; после этого откройте заявку из кабинета.':'').'</p></td></tr>'
      .'<tr><td align="center" style="padding:20px;background:#10373A;border-top:1px solid #E3ECEB;color:#D0E8E7;font-size:12px">'.itklik_email_escape($brand).($brand!==$footer?' · '.itklik_email_escape($footer):'').($details!==''?'<br><br>'.$details:'').'</td></tr></table>'
      .'</td></tr></table></body></html>';
}
function itklik_email_mime(string $subject,string $plain,array $opts=[]): array {
    $boundary='itklik_'.bin2hex(random_bytes(12));
    $html=itklik_email_html($subject,$plain,$opts);
    $part=function($mime,$text)use($boundary){return '--'.$boundary."\r\nContent-Type: $mime; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n".chunk_split(base64_encode($text),76,"\r\n");};
    $body=$part('text/plain',$plain).$part('text/html',$html).'--'.$boundary."--\r\n";
    return ['html'=>$html,'header'=>'Content-Type: multipart/alternative; boundary="'.$boundary.'"','body'=>$body];
}

// Generated user text is framed line-by-line. A user line cannot imitate a history heading or author.
function itk1713_email_quote(string $v): string {return '│ '.(preg_replace('/\R/u',"\n│ ",$v)??str_replace("\n","\n│ ",$v));}
function rc1712_email_event(string $subject): array {
 foreach([
  ['~просроч|срок ист[её]к~iu','Нарушение срока','#B42318'],
  ['~без ответа|ожидает ответа|напоминание~iu','Требует внимания','#995D08'],
  ['~закрыт|решен|решён~iu','Заявка решена','#166534'],
  ['~длительн|этап~iu','Ход выполнения','#6941A5'],
  ['~оцен|обратная связь~iu','Качество обслуживания','#946200'],
  ['~регистрац|аккаунт|подтвердите~iu','Учётная запись','#2457A6'],
  ['~парол~iu','Безопасность учётной записи','#2457A6'],
  ['~создание заявки|новая заявка~iu','Новое обращение','#2457A6'],
  ['~ответ~iu','Новое сообщение','#087F84'],
 ] as [$pattern,$label,$color])if(preg_match($pattern,$subject))return [$label,$color];
 return ['Уведомление службы поддержки','#087F84'];
}
function rc1712_email_block(string $text,string $site,string $kind='text',string $title=''): string {
 $palette=['text'=>['#F1F6F6','#24565B'],'history'=>['#E6F3F4','#087F84'],'staff'=>['#EFF2F6','#455B78'],'alert'=>['#FFF2DC','#995D08'],'success'=>['#E8F5EC','#166534']];[$bg,$fg]=$palette[$kind]??$palette['text'];
 return '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:0 0 12px;background:'.$bg.';border:1px solid #DCE7E8;border-radius:8px;table-layout:fixed"><tr><td style="padding:14px 16px;color:#173538;font-size:14px;line-height:1.6;word-break:break-word">'.($title!==''?'<div style="font-size:12px;font-weight:bold;color:'.$fg.';padding-bottom:8px">'.itklik_email_escape($title).'</div>':'').itklik_email_linkify(preg_replace('/^│ /mu','',$text)??$text,$site).'</td></tr></table>';
}
function rc178_email_body(string $display,string $site,int $ticket): string {
 $lines=preg_split('/\R/u',$display);if($lines===false)return rc1712_email_block($display,$site);
 $out='';$rows=[];$text=[];$history=false;$msg=null;
 $labels=['Пользователь','Логин','Email','Организация','Подразделение','Роль','Статус','Дата','Регистратор','Создано','Пропущено дубликатов','Номер пользователя','Способ','Клиент','Приоритет','Тема','Исполнитель','Ошибок','Дата регистрации','Время'];
 $heading=fn($v)=>'<h2 style="font-size:17px;line-height:1.4;margin:18px 0 10px;color:#173538">'.itklik_email_escape($v).'</h2>';
 $flushText=function()use(&$text,&$out,$site){if($text){$s=trim(implode("\n",$text));if($s!==''){$kind=preg_match('/^(Заявка без ответа|Срок ист[её]к|Скоро истекает срок|Напоминаем)/u',$s)?'alert':(preg_match('/^Заявка закрыта/u',$s)?'success':'text');$out.=rc1712_email_block($s,$site,$kind);}$text=[];}};
 $flushRows=function()use(&$rows,&$out,$site){if(!$rows)return;$out.='<table cellpadding="0" cellspacing="0" width="100%" style="border-collapse:collapse;margin:0 0 16px;border:1px solid #D7E5E5;table-layout:fixed">';foreach($rows as $i=>$r)$out.='<tr style="background:'.($i%2?'#FFFFFF':'#E6F2F1').'"><th align="left" scope="row" style="padding:11px 9px;border-bottom:1px solid #D7E5E5;width:34%;font-size:13px;color:#405C60;word-break:break-word">'.itklik_email_escape($r[0]).'</th><td style="padding:11px 9px;border-bottom:1px solid #D7E5E5;color:#173538;font-size:14px;word-break:break-word">'.itklik_email_linkify($r[1],$site).'</td></tr>';$out.='</table>';$rows=[];};
 $flushMsg=function()use(&$msg,&$out,$site){if($msg!==null){$out.=rc1712_email_block(implode("\n",$msg['lines']),$site,$msg['kind'],$msg['author']);$msg=null;}};
 foreach($lines as $l){
  if(str_starts_with($l,'│ ')){if($history&&$msg!==null)$msg['lines'][]=$l;else{$flushRows();$text[]=$l;}continue;}
  if(trim($l)==='История переписки:'){$flushText();$flushRows();$flushMsg();$history=true;$out.=$heading('История переписки');continue;}
  if($history){if(preg_match('/^— (.+?) \(\d{2}\.\d{2} \d{2}:\d{2}\):\s*/u',$l,$m)){$flushMsg();$msg=['author'=>rtrim(substr($m[0],strlen('— ')),': '),'kind'=>str_starts_with($m[1],'Специалист ·')?'staff':'history','lines'=>[substr($l,strlen($m[0]))]];continue;}if($msg!==null){if(trim($l)==='Обратная связь:'||preg_match('/^Открыть(?: заявку(?: №[0-9]+)?)?:/u',$l)){$flushMsg();$history=false;}else{$msg['lines'][]=$l;continue;}}elseif(trim($l)!==''){$history=false;}else continue;}
  if($ticket&&preg_match('/^Статус: (.*?) · приоритет: (.*)$/u',$l,$m)){$flushText();$rows[]=['Статус',$m[1]];$rows[]=['Приоритет',$m[2]];continue;}
  if(preg_match('/^([^:]{1,40}):\s*(.*)$/u',$l,$m)&&in_array($m[1],$labels,true)){$flushText();$rows[]=[$m[1],$m[2]!==''?$m[2]:'—'];continue;}
  $flushRows();if(in_array(trim($l),['Ответ специалиста:','Ответ клиента:','Описание заявки:','Обратная связь:','Этапы работы:','Вложения:'],true)){$flushText();$out.=$heading(rtrim(trim($l),':'));continue;}
  if(trim($l)===''){$flushText();continue;}$text[]=$l;
 }$flushMsg();$flushRows();$flushText();return $out;
}
