<?php
/** ИТ-Клик.Поддержка — агрегаты администратора, RC3. Подключается через api.php. */
// Calendar boundaries shared by analytics and legacy report. Reject normalized invalid dates.
function itk_audit_period(array $in, DateTimeZone $tz): array {
    $from=$in['from']??null;$to=$in['to']??null;
    if(!is_string($from)||!is_string($to)||!preg_match('/^\d{4}-\d{2}-\d{2}$/D',$from)||!preg_match('/^\d{4}-\d{2}-\d{2}$/D',$to))throw new InvalidArgumentException('Укажите период в формате ГГГГ-ММ-ДД');
    $d1=DateTimeImmutable::createFromFormat('!Y-m-d',$from,$tz);$d2=DateTimeImmutable::createFromFormat('!Y-m-d',$to,$tz);
    if(!$d1||!$d2||$d1->format('Y-m-d')!==$from||$d2->format('Y-m-d')!==$to||$d2<$d1||$d1->diff($d2)->days>366)throw new InvalidArgumentException('Период от 1 до 367 дней');
    $days=$d1->diff($d2)->days+1;
    return [$d1,$d2,$d1->getTimestamp(),$d2->modify('+1 day')->getTimestamp(),$d1->modify('-'.$days.' days')->getTimestamp()];
}
function itklik_analytics(array $in): array {
    global $C;
    $tz=new DateTimeZone((string)($C['tz']??'Asia/Yekaterinburg'));
    [$d1,$d2,$start,$end,$previousStart]=itk_audit_period($in,$tz);
    $from=$d1->format('Y-m-d');$to=$d2->format('Y-m-d');
    $org=mb_substr(trim((string)($in['org']??'')),0,160);$cat=mb_substr(trim((string)($in['cat']??'')),0,80);
    $agent=$in['agent']??'';if(!is_string($agent)&&!is_int($agent))throw new InvalidArgumentException('Неверный исполнитель');$agent=(string)$agent;if($agent!==''&&$agent!=='0'&&(!ctype_digit($agent)||strlen($agent)>10||(int)$agent<=0))throw new InvalidArgumentException('Неверный исполнитель');
    $extra='';$args=[];
    if($org!==''){$extra.=' AND u.org=?';$args[]=$org;}
    if($cat!==''){$extra.=' AND t.cat=?';$args[]=$cat;}
    if($agent!==''){$extra.=' AND COALESCE(t.asg,0)=?';$args[]=(int)$agent;}
    $base=' FROM tickets t JOIN users u ON u.id=t.uid WHERE t.mto IS NULL AND t.is_long_term=0'.$extra;
    $cr=' AND t.cr>=? AND t.cr<?';$rs=' AND t.rs>=? AND t.rs<?';
    $cohort=one('SELECT COUNT(*) n,COALESCE(SUM(t.st<>"resolved"),0) active,COALESCE(SUM(t.st="waiting"),0) waiting,COALESCE(SUM(t.st<>"resolved" AND t.paused=0 AND t.due>0 AND t.due<?),0) overdue,AVG(CASE WHEN t.fr>=t.cr THEN (t.fr-t.cr)/60 END) first_avg,AVG(CASE WHEN t.rs>=t.cr THEN (t.rs-t.cr)/3600 END) res_avg,COALESCE(SUM(t.fr>=t.cr AND t.d1>0 AND t.fr<=t.d1),0) first_ok,COALESCE(SUM(t.fr>=t.cr AND t.d1>0),0) first_total,COALESCE(SUM(t.rs>=t.cr AND t.d2>0 AND t.rs<=t.d2),0) res_ok,COALESCE(SUM(t.rs>=t.cr AND t.d2>0),0) res_total,COUNT(DISTINCT t.uid) clients,AVG(CASE WHEN t.rate BETWEEN 1 AND 5 THEN t.rate END) rating'.$base.$cr,array_merge([time()],$args,[$start,$end]));
    $solved=one('SELECT COUNT(*) n'.$base.$rs,array_merge($args,[$start,$end]));
    
    $previous=one('SELECT COUNT(*) n'.$base.$cr,array_merge($args,[$previousStart,$start]));
    $group=function($field,$limit=15) use($base,$cr,$args,$start,$end){$sql='SELECT '.$field.' label,COUNT(*) n'.$base.$cr.' GROUP BY '.$field.' ORDER BY n DESC LIMIT '.(int)$limit;
       return array_map(fn($r)=>['label'=>(string)($r['label']??''),'n'=>(int)$r['n']],all($sql,array_merge($args,[$start,$end])));};
    // История из БД сгруппирована сначала по UTC-минутам, затем по локальной дате PHP.
    // Так избежать различий часовых поясов MySQL и PHP при группировке дат.
    $timeline=[];$day=$d1;while($day<=$d2){$timeline[$day->format('Y-m-d')]=['day'=>$day->format('d.m'),'date'=>$day->format('Y-m-d'),'created'=>0,'solved'=>0];$day=$day->modify('+1 day');}
    foreach([['cr','created'],['rs','solved']] as [$timeField,$key]){
      $where=$timeField==='cr'?$cr:$rs;
      $hourRows=all('SELECT FLOOR(t.'.$timeField.'/60) minute_bucket,COUNT(*) n'.$base.$where.' GROUP BY minute_bucket',array_merge($args,[$start,$end]));
      foreach($hourRows as $r){$stamp=(int)$r['minute_bucket']*60;$date=(new DateTimeImmutable('@'.$stamp))->setTimezone($tz)->format('Y-m-d');if(isset($timeline[$date]))$timeline[$date][$key]+=(int)$r['n'];}
    }
    $orgs=all('SELECT COALESCE(NULLIF(u.org,""),"Без организации") label,COUNT(*) n,COALESCE(SUM(t.st="resolved"),0) solved,COALESCE(SUM(t.st<>"resolved" AND t.paused=0 AND t.due>0 AND t.due<?),0) overdue'.$base.$cr.' GROUP BY u.org ORDER BY n DESC LIMIT 30',array_merge([time()],$args,[$start,$end]));
    $staff=all('SELECT COALESCE(s.name,"Не назначен") label,COUNT(*) n,COALESCE(SUM(t.st="resolved"),0) solved,AVG(CASE WHEN t.fr>=t.cr THEN (t.fr-t.cr)/60 END) first_avg FROM tickets t JOIN users u ON u.id=t.uid LEFT JOIN users s ON s.id=t.asg WHERE t.mto IS NULL AND t.is_long_term=0'.$extra.$cr.' GROUP BY t.asg,s.name ORDER BY n DESC LIMIT 30',array_merge($args,[$start,$end]));
    // Статусы из st_log берём только для оценки повторного открытия; не подменяем ими факт повторного обращения.
    $reopened=(int)(one('SELECT COUNT(DISTINCT t.id) n'.$base.$cr.' AND EXISTS(SELECT 1 FROM st_log z JOIN st_log z2 ON z2.tid=z.tid AND z2.id>z.id WHERE z.tid=t.id AND z.st="resolved" AND z2.st<>"resolved")',array_merge($args,[$start,$end]))['n']??0);
    $repeat=(int)(one('SELECT COUNT(*) n'.$base.$cr.' AND EXISTS(SELECT 1 FROM tickets older WHERE older.uid=t.uid AND older.id<t.id AND older.mto IS NULL AND older.is_long_term=0 AND older.cr BETWEEN t.cr-1209600 AND t.cr AND ((t.ttype<>"" AND older.ttype=t.ttype) OR (t.ttype="" AND older.cat=t.cat)))',array_merge($args,[$start,$end]))['n']??0);
    $mail=null;
    if($org===''&&$cat===''&&$agent===''){
       $mail=one('SELECT COUNT(*) total,COALESCE(SUM(st="sent"),0) sent,COALESCE(SUM(st="queued"),0) queued,COALESCE(SUM(st="error"),0) errors,COALESCE(SUM(tries>1),0) retries FROM mail_log ml WHERE ml.t>=? AND ml.t<? AND NOT EXISTS (SELECT 1 FROM tickets lt WHERE lt.id=ml.tid AND lt.is_long_term=1)',[$start,$end]);
       foreach($mail as $k=>$v)$mail[$k]=(int)$v;
    }
    $percent=fn($a,$b)=>$b>0?round($a*100/$b,1):null;
    return ['from'=>$from,'to'=>$to,'filters'=>['org'=>$org,'cat'=>$cat,'agent'=>$agent],'created'=>(int)$cohort['n'],'created_previous'=>(int)$previous['n'],'solved'=>(int)$solved['n'],'active_now_from_cohort'=>(int)$cohort['active'],'waiting_now_from_cohort'=>(int)$cohort['waiting'],'overdue_now_from_cohort'=>(int)$cohort['overdue'],
      'first_avg'=>$cohort['first_avg']!==null?round((float)$cohort['first_avg'],1):null,'resolution_avg'=>$cohort['res_avg']!==null?round((float)$cohort['res_avg'],1):null,'rating'=>$cohort['rating']!==null?round((float)$cohort['rating'],1):null,
      'sla_first'=>$percent((int)$cohort['first_ok'],(int)$cohort['first_total']),'sla_res'=>$percent((int)$cohort['res_ok'],(int)$cohort['res_total']),'sla_first_sample'=>(int)$cohort['first_total'],'sla_res_sample'=>(int)$cohort['res_total'],
      'clients'=>(int)$cohort['clients'],'reopened'=>$reopened,'repeated'=>$repeat,'timeline'=>array_values($timeline),'status'=>$group('t.st'),'categories'=>$group('t.cat'),'types'=>$group('t.ttype',12),'priorities'=>$group('t.pri'),'orgs'=>array_map(fn($x)=>['label'=>$x['label'],'n'=>(int)$x['n'],'solved'=>(int)$x['solved'],'overdue'=>(int)$x['overdue']],$orgs),'staff'=>array_map(fn($x)=>['label'=>$x['label'],'n'=>(int)$x['n'],'solved'=>(int)$x['solved'],'first_avg'=>$x['first_avg']!==null?round((float)$x['first_avg'],1):null],$staff),'mail'=>$mail,
      'definitions'=>['created'=>'Созданные в период','solved'=>'Дата решения в период','current_status'=>'Текущий статус заявок, созданных в период; не исторический снимок','sla'=>'Доля среди записей с рассчитанным сроком и фактическим ответом/решением','email'=>'Принято сервером отправки; фактическая доставка адресату не подтверждается','staff'=>'Текущий исполнитель заявки']];
}
