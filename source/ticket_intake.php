<?php
/** IT-Клик.Поддержка 1.6 RC4 — автономная классификация свободного описания.
 * Не требует внешнего AI, не выполняет запросы к БД и пригоден для unit-тестов.
 */
declare(strict_types=1);
function itk_words(string $s): string {
    $s=mb_strtolower(str_replace('Ё','Е',$s),'UTF-8');
    $s=str_replace('ё','е',$s);
    return trim(preg_replace('/[^\p{L}\p{N}]+/u',' ',$s)??'');
}
function itk_phrase_match(string $hay,string $needle): bool {
    $needle=itk_words($needle);
    if($needle==='')return false;
    return strpos(' '.$hay.' ',' '.$needle.' ')!==false;
}
function itk_intake_category(string $category,array $categories): ?string {
    $group=itk_words($category);
    $aliases=[
      'certificate'=>['сертификат','подпис','эцп','крипто','токен','ключ'],
      'vpn'=>['випнет','vipnet','vpn','защищенн'],
      'printer'=>['принтер','сканер','печать','оргтехник','оборудован'],
      'network'=>['интернет','сет','wifi','wi fi','доступ к сет'],
      'mail'=>['почта','email','e mail','письм'],
      'account'=>['парол','учетн','аккаунт','доступ'],
      'software'=>['програм','1с','систем','приложен','портал','office','офис','word','excel','эксел','ексел','таблиц','редактор','пакет'],
      'files'=>['документ','файл','папк','pdf'],
    ];
    foreach($categories as $c){
      $name=(string)($c['name']??$c);
      $n=itk_words($name);
      if($n===$group)return $name;
      foreach($aliases[$group]??[] as $a)if(strpos($n,itk_words($a))!==false)return $name;
    }
    return null;
}
function itk_intake_classify(string $text,array $categories,array $types=[],array $rules=[]): array {
    $n=itk_words($text);
    $fallback=null;
    foreach($categories as $cat){$name=(string)($cat['name']??$cat);if(preg_match('/другое|прочие|не определен/u',itk_words($name))){$fallback=$name;break;}}
    $fallback??='Другое';
    $patterns=[
      'certificate'=>['/крипто ?про|криптопро|cryptopro|крипто/u','/электронн\w* подпис|эцп|эп\b|подписа\w* документ/u','/сертификат|рутокен|етокен|e token|usb токен/u'],
      'vpn'=>['/vipnet|ви ?пнет|випнет|vpn|защищенн\w* соединен/u'],
      'printer'=>['/принтер|печата\w*|напечат|печать|бумаг\w* заж|замяти\w* бумаг|сканер|сканирован/u'],
      'network'=>['/интернет|wifi|wi fi|вай ?фай|роутер|маршрутизатор|локальн\w* сет|сетев\w* папк|сетев\w* диск/u'],
      'mail'=>['/почт\w* (не |)(работ|отправ|приход|откры)|письм\w* (не |)(отправ|приход|получ)|не приход\w* письм|не отправ\w* письм|не работ\w* почт|smtp|imap|outlook|почтов\w* ящик/u'],
      'account'=>['/забыл\w* парол|смен\w* парол|сброс\w* парол|учетн\w* запис|аккаунт|не могу войти|не пускает в кабинет|заблокирован\w* доступ/u'],
      'software'=>['/1с\b|суфд|электронн\w* бюджет|программ\w* (не |)(запуск|работ|откры)|приложен\w* (не |)(запуск|работ)|обновлен\w* программ/u','/excel|эксел\w*|эксель\w*|ексел\w*|ексель\w*|microsoft office|ms office|libreoffice|word|ворд\w*|xlsx?\b|docx?\b|табличн\w* редактор/u'],
      'files'=>['/pdf|не открыва\w* файл|удален\w* файл|восстанов\w* файл|документ\w* (не |)(откры|сохран)/u'],
    ];
    $score=[];
    foreach($patterns as $group=>$regexes){$p=0;foreach($regexes as $regex)if(preg_match($regex,$n))$p+=3;if($p)$score[$group]=$p;}
    // Добавленные администратором правила имеют преимущество, но ограничены реальным справочником.
    foreach($rules as $rule){if(!is_array($rule))continue;$phrase=(string)($rule['phrase']??'');$cat=(string)($rule['cat']??'');if($phrase===''||$cat==='')continue;if(!itk_phrase_match($n,$phrase))continue;foreach($categories as $item){$nm=(string)($item['name']??$item);if($nm===$cat)return ['category'=>$cat,'type'=>null,'confidence'=>'high','source'=>'admin-rule'];}}
    if(!$score)return ['category'=>$fallback,'type'=>null,'confidence'=>'low','source'=>'fallback'];
    arsort($score);
    // Названные офисные программы рассматриваем прежде всего как ПО, не как «Прочие обращения».
    // Если подходящей категории ПО в справочнике нет, сохранится стандартный выбор по другим группам.
    if(isset($score['software'])&&preg_match('/excel|эксел|эксель|ексел|ексель|microsoft office|ms office|libreoffice|word|ворд|xlsx?\b|docx?\b/u',$n)
       &&itk_intake_category('software',$categories)!==null){
       $score['software']=max($score)+1;arsort($score);
    }
    $bestCat=null;$bestGroup=null;$bestScore=0;
    foreach($score as $group=>$val){$candidate=itk_intake_category($group,$categories);if($candidate!==null){$bestCat=$candidate;$bestGroup=$group;$bestScore=$val;break;}}
    if($bestCat===null)return ['category'=>$fallback,'type'=>null,'confidence'=>'low','source'=>'fallback'];
    $matchedType=null;$rank=0;
    foreach($types as $y){if((string)($y['cat']??'')!==$bestCat||(int)($y['act']??1)!==1)continue;
      $typeWords=array_values(array_filter(explode(' ',itk_words((string)($y['name']??''))),fn($w)=>mb_strlen($w)>=4&&!in_array($w,['работает','работать','проблема','ошибка','доступа','необходимо','настроить'],true)));
      $hits=0;foreach($typeWords as $word){if(itk_phrase_match($n,$word))$hits++;}
      if($hits>=2&&$hits>$rank){$rank=$hits;$matchedType=$y;}
    }
    return ['category'=>$bestCat,'type'=>$matchedType,'confidence'=>($bestScore>=3?'high':'medium'),'source'=>$bestGroup];
}
function itk_intake_title(string $text): string {
    $n=itk_words($text);
    $special=[
     ['~(?:крипто ?про|криптопро|cryptopro)~u','Не работает КриптоПро'],
     ['~(?:подписа\w* документ|подписан\w* документ|электронн\w* подпис)~u','Проблема с электронной подписью'],
     ['~(?:vipnet|ви ?пнет|випнет)~u','Проблема с ViPNet'],
     ['~(?:принтер|печата\w*|печать)~u','Проблема с печатью'],
     ['~(?:интернет|wi fi|wifi|вай ?фай)~u','Проблема с подключением к сети'],
     ['~(?:почт\w*|письм\w*|outlook)~u','Проблема с электронной почтой'],
     ['~(?:парол\w*|учетн\w* запис)~u','Проблема со входом в систему'],
     ['~(?:сетев\w* папк|сетев\w* диск)~u','Нет доступа к сетевому ресурсу'],
     ['~(?:1с\b)~u','Проблема с 1С'],
     ['~(?:excel|эксел\w*|эксель\w*|ексел\w*|ексель\w*)~u','Проблема с Microsoft Excel'],
     ['~(?:word|ворд\w*)~u','Проблема с Microsoft Word'],
    ];
    foreach($special as [$pat,$label])if(preg_match($pat,$n))return $label;
    $t=trim(preg_replace('/\s+/u',' ',strip_tags($text))??'');
    $t=preg_replace('/^(здравствуйте[!. ,]*|добрый день[!. ,]*|помогите[!. ,]*|пожалуйста[!. ,]*)+/iu','',$t)??$t;
    $t=trim($t);
    if(mb_strlen($t)<7)return 'Обращение в техническую поддержку';
    $one=preg_split('/[.!?\n]+/u',$t,2)[0]??$t;
    $one=mb_substr(trim($one),0,100);
    return $one!==''?mb_strtoupper(mb_substr($one,0,1)).mb_substr($one,1):'Обращение в техническую поддержку';
}
function itk_intake_help(string $text): array {
    $original=trim($text);
    $polished=preg_replace('/\s+/u',' ',$original)??$original;
    $polished=preg_replace('/\bне пашет\b/iu','не работает',$polished)??$polished;
    $polished=preg_replace('/\bнорм было\b/iu','работало нормально',$polished)??$polished;
    $polished=trim($polished);
    if($polished!==''&&!preg_match('/[.!?]$/u',$polished))$polished.='.';
    if($polished!=='')$polished=mb_strtoupper(mb_substr($polished,0,1)).mb_substr($polished,1);
    if(mb_strlen($original)<100&&$polished!=='')$polished.=' Прошу помочь разобраться с проблемой и восстановить работу.';
    $n=itk_words($text);
    $question='Если есть сообщение об ошибке, добавьте его текст или скриншот.';
    if(preg_match('/принтер|сканер|печать/u',$n))$question='Если известно, укажите модель устройства и сообщение об ошибке.';
    elseif(preg_match('/крипто|сертификат|эцп|подпис/u',$n))$question='Если появляется ошибка, укажите её точный текст или приложите скриншот.';
    elseif(preg_match('/интернет|wifi|wi fi|сет\w* папк/u',$n))$question='Уточните, проблема только на вашем компьютере или у других тоже.';
    elseif(preg_match('/парол|учетн|аккаунт/u',$n))$question='Укажите название системы, но не сообщайте пароль.';
    return ['suggestion'=>$polished,'question'=>$question,'changed'=>$polished!==$original];
}
