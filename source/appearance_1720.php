<?php
declare(strict_types=1);
// Pure preference contract. No endpoint, persistence or authentication side effects.
final class Appearance1720 {
    public const PALETTES = ['blue', 'teal', 'warm'];
    public const MODES = ['light', 'dark', 'system'];
    public static function defaults(): array {
        return ['palette' => 'blue', 'mode' => 'system'];
    }
    public static function validate(array $input): array {
        if (count($input) !== 2 || !array_key_exists('palette', $input) || !array_key_exists('mode', $input)
            || !is_string($input['palette']) || !is_string($input['mode'])
            || !in_array($input['palette'], self::PALETTES, true)
            || !in_array($input['mode'], self::MODES, true)) {
            throw new InvalidArgumentException('Invalid appearance preferences');
        }
        return ['palette' => $input['palette'], 'mode' => $input['mode']];
    }
    public static function fromStored(?array $stored, mixed $legacyMode = null): array {
        if ($stored !== null) {
            try { return self::validate($stored); } catch (InvalidArgumentException $e) { /* fallback */ }
        }
        $fallback = self::defaults();
        if (is_string($legacyMode) && in_array($legacyMode, ['light', 'dark'], true)) $fallback['mode'] = $legacyMode;
        return $fallback;
    }
}

/** Internal PDO repository. Session identity comes only from the authenticated API. */
final class Appearance1720Denied extends RuntimeException {}
final class Appearance1720Store {
    public function __construct(private PDO $pdo) {}
    public static function key(int $uid): string {
        if ($uid <= 0) throw new InvalidArgumentException('Invalid user');
        return 'appearance_1720_'.$uid;
    }
    private function query(string $sql, array $params): PDOStatement {
        $s=$this->pdo->prepare($sql); $s->execute($params); return $s;
    }
    // Own transaction. Lock order: users, sessions, settings.
    public function current(array $session, string $hash, bool $require2fa, ?array $value = null): array {
        if ($value !== null) $value=Appearance1720::validate($value);
        $uid=$session['uid']??null;
        if (!is_int($uid)||$uid<=0||!is_int($session['sv']??null)||!preg_match('/^[a-f0-9]{64}$/D',$hash))
            throw new Appearance1720Denied('Session unavailable');
        if ($this->pdo->inTransaction()) throw new LogicException('Expected own transaction');
        $this->pdo->beginTransaction();
        try {
            $u=$this->query('SELECT id,sv,status,role,force_pw,totp_on FROM users WHERE id=? FOR UPDATE',[$uid])->fetch(PDO::FETCH_ASSOC);
            $s=$this->query('SELECT id FROM sessions WHERE uid=? AND sh=? FOR UPDATE',[$uid,$hash])->fetch(PDO::FETCH_ASSOC);
            if (!$u||!$s||(int)$u['sv']!==$session['sv']||$u['status']!=='on'||!in_array($u['role'],['a','o','c'],true)||!empty($u['force_pw'])||($require2fa&&$u['role']!=='c'&&empty($u['totp_on'])))
                throw new Appearance1720Denied('Session unavailable');
            $key=self::key($uid);
            if ($value!==null) {
                $this->query('INSERT INTO settings(k,v) VALUES(?,?) ON DUPLICATE KEY UPDATE v=VALUES(v)',[$key,json_encode($value,JSON_THROW_ON_ERROR)]);
            }
            $raw=$this->query('SELECT v FROM settings WHERE k=? FOR UPDATE',[$key])->fetchColumn();
            $decoded=is_string($raw)&&strlen($raw)<=256?json_decode($raw,true):null;
            $stored=false;
            if (is_array($decoded)) {
                try { $decoded=Appearance1720::validate($decoded); $stored=true; } catch (InvalidArgumentException $e) { $decoded=null; }
            }
            $result=['appearance'=>Appearance1720::fromStored(is_array($decoded)?$decoded:null),'stored'=>$stored];
            $this->pdo->commit();
            return $result;
        } catch (Throwable $e) {
            if ($this->pdo->inTransaction()) $this->pdo->rollBack();
            throw $e;
        }
    }
}
