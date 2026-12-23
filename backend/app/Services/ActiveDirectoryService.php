<?php

namespace App\Services;

use Illuminate\Support\Carbon;
use RuntimeException;

class ActiveDirectoryService
{
    private const PROTECTED_ACCOUNTS = ['administrator', 'krbtgt', 'guest'];

    /**
     * @return array<string, mixed>
     */
    public function overview(): array
    {
        $cfg = $this->config();
        $domainInfo = [
            'enabled' => (bool) $cfg['enabled'],
            'connected' => false,
            'error' => null,
            'realm' => $cfg['realm'],
            'netbios' => $cfg['netbios'],
            'base_dn' => $cfg['base_dn'],
            'host' => $cfg['host'],
            'port' => $cfg['port'],
            'use_tls' => (bool) $cfg['use_tls'],
        ];

        if (! $cfg['enabled']) {
            $domainInfo['error'] = 'Active Directory integration is disabled (AD_ENABLED=false).';

            return [
                'domain' => $domainInfo,
                'summary' => ['users' => 0, 'enabled_users' => 0, 'locked_users' => 0, 'groups' => 0, 'computers' => 0],
                'users' => [],
                'groups' => [],
                'computers' => [],
            ];
        }

        if (! function_exists('ldap_connect')) {
            $domainInfo['error'] = 'PHP ext-ldap is not installed on this runtime.';

            return [
                'domain' => $domainInfo,
                'summary' => ['users' => 0, 'enabled_users' => 0, 'locked_users' => 0, 'groups' => 0, 'computers' => 0],
                'users' => [],
                'groups' => [],
                'computers' => [],
            ];
        }

        try {
            $conn = $this->connect();
            $domainInfo['connected'] = true;

            $users = $this->fetchUsers($conn, $cfg['base_dn']);
            $groups = $this->fetchGroups($conn, $cfg['base_dn']);
            $computers = $this->fetchComputers($conn, $cfg['base_dn']);

            @ldap_unbind($conn);

            return [
                'domain' => $domainInfo,
                'summary' => [
                    'users' => count($users),
                    'enabled_users' => count(array_filter($users, fn (array $u) => $u['enabled'])),
                    'locked_users' => count(array_filter($users, fn (array $u) => $u['locked'])),
                    'groups' => count($groups),
                    'computers' => count($computers),
                ],
                'users' => $users,
                'groups' => $groups,
                'computers' => $computers,
            ];
        } catch (RuntimeException $e) {
            $domainInfo['error'] = $e->getMessage();

            return [
                'domain' => $domainInfo,
                'summary' => ['users' => 0, 'enabled_users' => 0, 'locked_users' => 0, 'groups' => 0, 'computers' => 0],
                'users' => [],
                'groups' => [],
                'computers' => [],
            ];
        }
    }

    /**
     * @param  array{username: string, display_name: string, password: string, email?: ?string, department?: ?string, title?: ?string, group?: ?string}  $data
     * @return array<string, mixed>
     */
    public function createUser(array $data): array
    {
        $cfg = $this->config();
        $conn = $this->connect();

        try {
            $username = trim($data['username']);
            $displayName = trim($data['display_name']);
            $dn = 'CN='.ldap_escape($displayName, '', LDAP_ESCAPE_DN).',CN=Users,'.$cfg['base_dn'];
            $upn = strtolower($username).'@'.strtolower($cfg['realm']);

            $entry = [
                'objectClass' => ['top', 'person', 'organizationalPerson', 'user'],
                'cn' => $displayName,
                'displayName' => $displayName,
                'sAMAccountName' => $username,
                'userPrincipalName' => $upn,
                'unicodePwd' => $this->encodePassword($data['password']),
                'userAccountControl' => '512', // NORMAL_ACCOUNT (enabled)
            ];

            if (! empty($data['email'])) {
                $entry['mail'] = trim($data['email']);
            }
            if (! empty($data['department'])) {
                $entry['department'] = trim($data['department']);
            }
            if (! empty($data['title'])) {
                $entry['title'] = trim($data['title']);
            }

            if (! @ldap_add($conn, $dn, $entry)) {
                throw new RuntimeException('Failed to create AD user: '.ldap_error($conn));
            }

            if (! empty($data['group'])) {
                $this->modifyGroupMembership($conn, $cfg['base_dn'], trim($data['group']), $dn, 'add');
            }

            return [
                'dn' => $dn,
                'sam_account_name' => $username,
                'display_name' => $displayName,
                'user_principal_name' => $upn,
            ];
        } finally {
            @ldap_unbind($conn);
        }
    }

    public function setUserEnabled(string $username, bool $enabled): void
    {
        $this->guardNotProtected($username);
        $cfg = $this->config();
        $conn = $this->connect();

        try {
            $user = $this->findUserBySam($conn, $cfg['base_dn'], $username);
            $uac = (int) ($user['useraccountcontrol'][0] ?? 512);
            $newUac = $enabled ? ($uac & ~2) : ($uac | 2);

            if (! @ldap_modify($conn, $user['dn'], ['userAccountControl' => (string) $newUac])) {
                throw new RuntimeException('Failed to update user status: '.ldap_error($conn));
            }
        } finally {
            @ldap_unbind($conn);
        }
    }

    public function unlockUser(string $username): void
    {
        $cfg = $this->config();
        $conn = $this->connect();

        try {
            $user = $this->findUserBySam($conn, $cfg['base_dn'], $username);
            if (! @ldap_modify($conn, $user['dn'], ['lockoutTime' => '0'])) {
                throw new RuntimeException('Failed to unlock user: '.ldap_error($conn));
            }
        } finally {
            @ldap_unbind($conn);
        }
    }

    public function resetPassword(string $username, string $newPassword): void
    {
        $cfg = $this->config();
        $conn = $this->connect();

        try {
            $user = $this->findUserBySam($conn, $cfg['base_dn'], $username);
            if (! @ldap_modify($conn, $user['dn'], ['unicodePwd' => $this->encodePassword($newPassword)])) {
                throw new RuntimeException('Failed to reset password (ensure complexity rules & LDAPS): '.ldap_error($conn));
            }
        } finally {
            @ldap_unbind($conn);
        }
    }

    public function deleteUser(string $username): void
    {
        $this->guardNotProtected($username);
        $cfg = $this->config();
        $conn = $this->connect();

        try {
            $user = $this->findUserBySam($conn, $cfg['base_dn'], $username);
            if (! @ldap_delete($conn, $user['dn'])) {
                throw new RuntimeException('Failed to delete AD user: '.ldap_error($conn));
            }
        } finally {
            @ldap_unbind($conn);
        }
    }

    /**
     * @return array<string, mixed>
     */
    public function createGroup(string $name, ?string $description = null): array
    {
        $cfg = $this->config();
        $conn = $this->connect();

        try {
            $cleanName = trim($name);
            $dn = 'CN='.ldap_escape($cleanName, '', LDAP_ESCAPE_DN).',CN=Users,'.$cfg['base_dn'];

            $entry = [
                'objectClass' => ['top', 'group'],
                'cn' => $cleanName,
                'sAMAccountName' => $cleanName,
                'groupType' => '-2147483646', // Global security group
            ];
            if ($description !== null && trim($description) !== '') {
                $entry['description'] = trim($description);
            }

            if (! @ldap_add($conn, $dn, $entry)) {
                throw new RuntimeException('Failed to create AD group: '.ldap_error($conn));
            }

            return ['dn' => $dn, 'name' => $cleanName, 'description' => $description];
        } finally {
            @ldap_unbind($conn);
        }
    }

    public function addUserToGroup(string $username, string $groupName): void
    {
        $cfg = $this->config();
        $conn = $this->connect();

        try {
            $user = $this->findUserBySam($conn, $cfg['base_dn'], $username);
            $this->modifyGroupMembership($conn, $cfg['base_dn'], $groupName, $user['dn'], 'add');
        } finally {
            @ldap_unbind($conn);
        }
    }

    public function removeUserFromGroup(string $username, string $groupName): void
    {
        $cfg = $this->config();
        $conn = $this->connect();

        try {
            $user = $this->findUserBySam($conn, $cfg['base_dn'], $username);
            $this->modifyGroupMembership($conn, $cfg['base_dn'], $groupName, $user['dn'], 'remove');
        } finally {
            @ldap_unbind($conn);
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function config(): array
    {
        return (array) config('services.ad', []);
    }

    private function connect()
    {
        if (! function_exists('ldap_connect')) {
            throw new RuntimeException('PHP ext-ldap is not installed.');
        }

        $cfg = $this->config();
        $scheme = $cfg['use_tls'] ? 'ldaps' : 'ldap';
        $uri = "{$scheme}://{$cfg['host']}:{$cfg['port']}";

        $conn = @ldap_connect($uri);
        if (! $conn) {
            throw new RuntimeException("Unable to initialize LDAP connection to {$uri}");
        }

        ldap_set_option($conn, LDAP_OPT_PROTOCOL_VERSION, 3);
        ldap_set_option($conn, LDAP_OPT_REFERRALS, 0);
        ldap_set_option($conn, LDAP_OPT_NETWORK_TIMEOUT, 5);

        if (! @ldap_bind($conn, (string) $cfg['bind_dn'], (string) $cfg['bind_password'])) {
            $err = ldap_error($conn);
            @ldap_unbind($conn);
            throw new RuntimeException("AD LDAP bind failed: {$err}");
        }

        return $conn;
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function fetchUsers($conn, string $baseDn): array
    {
        $filter = '(&(objectCategory=person)(objectClass=user)(!(isCriticalSystemObject=TRUE)))';
        $attrs = ['dn', 'sAMAccountName', 'displayName', 'userPrincipalName', 'mail', 'department', 'title', 'userAccountControl', 'lockoutTime', 'memberOf', 'lastLogonTimestamp', 'whenCreated'];
        $sr = @ldap_search($conn, $baseDn, $filter, $attrs);
        if (! $sr) {
            return [];
        }

        $entries = ldap_get_entries($conn, $sr);
        $list = [];
        for ($i = 0; $i < ($entries['count'] ?? 0); $i++) {
            $row = $entries[$i];
            $sam = $row['samaccountname'][0] ?? '';
            if ($sam === '' || str_starts_with($sam, 'dns-')) {
                continue;
            }
            $uac = (int) ($row['useraccountcontrol'][0] ?? 512);
            $lockout = (int) ($row['lockouttime'][0] ?? 0);
            $groups = [];
            if (isset($row['memberof']) && is_array($row['memberof'])) {
                for ($g = 0; $g < ($row['memberof']['count'] ?? 0); $g++) {
                    $groups[] = $this->extractCn((string) $row['memberof'][$g]);
                }
            }

            $list[] = [
                'dn' => $row['dn'] ?? '',
                'sam_account_name' => $sam,
                'display_name' => $row['displayname'][0] ?? $sam,
                'user_principal_name' => $row['userprincipalname'][0] ?? '',
                'email' => $row['mail'][0] ?? null,
                'department' => $row['department'][0] ?? null,
                'title' => $row['title'][0] ?? null,
                'enabled' => ($uac & 2) === 0,
                'locked' => $lockout > 0,
                'groups' => $groups,
                'last_logon' => $this->filetimeToIso($row['lastlogontimestamp'][0] ?? null),
                'created_at' => $this->adTimeToIso($row['whencreated'][0] ?? null),
            ];
        }

        usort($list, fn (array $a, array $b) => strcasecmp($a['sam_account_name'], $b['sam_account_name']));

        return $list;
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function fetchGroups($conn, string $baseDn): array
    {
        $sr = @ldap_search($conn, $baseDn, '(objectCategory=group)', ['dn', 'cn', 'description', 'member']);
        if (! $sr) {
            return [];
        }

        $entries = ldap_get_entries($conn, $sr);
        $list = [];
        for ($i = 0; $i < ($entries['count'] ?? 0); $i++) {
            $row = $entries[$i];
            $members = [];
            if (isset($row['member']) && is_array($row['member'])) {
                for ($m = 0; $m < ($row['member']['count'] ?? 0); $m++) {
                    $members[] = $this->extractCn((string) $row['member'][$m]);
                }
            }
            $list[] = [
                'dn' => $row['dn'] ?? '',
                'name' => $row['cn'][0] ?? '',
                'description' => $row['description'][0] ?? null,
                'members_count' => count($members),
                'members' => $members,
            ];
        }

        usort($list, fn (array $a, array $b) => strcasecmp($a['name'], $b['name']));

        return $list;
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function fetchComputers($conn, string $baseDn): array
    {
        $sr = @ldap_search($conn, $baseDn, '(objectCategory=computer)', ['dn', 'cn', 'dNSHostName', 'operatingSystem', 'operatingSystemVersion', 'userAccountControl', 'lastLogonTimestamp', 'whenCreated']);
        if (! $sr) {
            return [];
        }

        $entries = ldap_get_entries($conn, $sr);
        $list = [];
        for ($i = 0; $i < ($entries['count'] ?? 0); $i++) {
            $row = $entries[$i];
            $uac = (int) ($row['useraccountcontrol'][0] ?? 4096);
            $list[] = [
                'dn' => $row['dn'] ?? '',
                'name' => $row['cn'][0] ?? '',
                'dns_host_name' => $row['dnshostname'][0] ?? null,
                'os' => $row['operatingsystem'][0] ?? null,
                'os_version' => $row['operatingsystemversion'][0] ?? null,
                'enabled' => ($uac & 2) === 0,
                'is_dc' => ($uac & 8192) !== 0,
                'last_logon' => $this->filetimeToIso($row['lastlogontimestamp'][0] ?? null),
                'created_at' => $this->adTimeToIso($row['whencreated'][0] ?? null),
            ];
        }

        return $list;
    }

    /**
     * @return array<string, mixed>
     */
    private function findUserBySam($conn, string $baseDn, string $sam): array
    {
        $filter = '(&(objectCategory=person)(objectClass=user)(sAMAccountName='.ldap_escape($sam, '', LDAP_ESCAPE_FILTER).'))';
        $sr = @ldap_search($conn, $baseDn, $filter, ['dn', 'sAMAccountName', 'userAccountControl']);
        if (! $sr) {
            throw new RuntimeException("User {$sam} not found.");
        }
        $entries = ldap_get_entries($conn, $sr);
        if (($entries['count'] ?? 0) < 1) {
            throw new RuntimeException("User {$sam} not found in Active Directory.");
        }

        return $entries[0];
    }

    private function modifyGroupMembership($conn, string $baseDn, string $groupName, string $memberDn, string $op): void
    {
        $filter = '(&(objectCategory=group)(cn='.ldap_escape($groupName, '', LDAP_ESCAPE_FILTER).'))';
        $sr = @ldap_search($conn, $baseDn, $filter, ['dn']);
        if (! $sr) {
            throw new RuntimeException("Group {$groupName} not found.");
        }
        $entries = ldap_get_entries($conn, $sr);
        if (($entries['count'] ?? 0) < 1) {
            throw new RuntimeException("Group {$groupName} not found.");
        }
        $groupDn = $entries[0]['dn'];

        $ok = $op === 'add'
            ? @ldap_mod_add($conn, $groupDn, ['member' => $memberDn])
            : @ldap_mod_del($conn, $groupDn, ['member' => $memberDn]);

        if (! $ok) {
            throw new RuntimeException("Failed to {$op} member in {$groupName}: ".ldap_error($conn));
        }
    }

    private function encodePassword(string $password): string
    {
        $encoded = iconv('UTF-8', 'UTF-16LE', '"'.$password.'"');
        if ($encoded === false) {
            throw new RuntimeException('Failed to encode AD password.');
        }

        return $encoded;
    }

    private function guardNotProtected(string $username): void
    {
        if (in_array(strtolower(trim($username)), self::PROTECTED_ACCOUNTS, true)) {
            throw new RuntimeException("Built-in account {$username} cannot be modified or deleted.");
        }
    }

    private function extractCn(string $dn): string
    {
        if (preg_match('/^CN=([^,]+)/i', $dn, $m)) {
            return $m[1];
        }

        return $dn;
    }

    private function filetimeToIso(?string $value): ?string
    {
        if (! $value || ! is_numeric($value) || (int) $value <= 0) {
            return null;
        }
        $unix = (int) floor(((float) $value / 10_000_000) - 11_644_473_600);
        if ($unix <= 0) {
            return null;
        }

        return Carbon::createFromTimestamp($unix)->toIso8601String();
    }

    private function adTimeToIso(?string $value): ?string
    {
        if (! $value || strlen($value) < 14) {
            return null;
        }
        $dt = Carbon::createFromFormat('YmdHis', substr($value, 0, 14), 'UTC');

        return $dt ? $dt->toIso8601String() : null;
    }
}
