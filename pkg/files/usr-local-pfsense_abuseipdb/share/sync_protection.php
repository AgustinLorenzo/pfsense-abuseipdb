<?php
/*
 * sync_protection.php - CLI helper for the pfSense-pkg-abuseipdb DDoS
 * protection. Creates/removes the "abuseipdb_block" alias and the floating
 * WAN block rule that feeds it, then reloads the filter.
 *
 * Usage: php sync_protection.php on|off
 */
require_once("/etc/inc/config.inc");
global $config;
if (function_exists('parse_config')) {
    $config = parse_config(true);
} else {
    config_read_file(true, false);
}

$enabled = (($argv[1] ?? '') === 'on');
$alias_name = 'abuseipdb_block';
$rule_descr = 'pfSense-pkg-abuseipdb auto block';
$state_file = '/var/db/pfsense_abuseipdb_blocks.list';
$feed_file = '/var/db/pfsense_abuseipdb_blocklist.txt';
$alias_table_file = '/var/db/aliastables/' . $alias_name . '.txt';

$aliases = config_get_path('aliases/alias', []);
$found = false;
$old_alias = [];
foreach ($aliases as $key => $a) {
    if (($a['name'] ?? '') === $alias_name) {
        $found = true;
        $old_alias = $a;
        $alias_key = $key;
        break;
    }
}

if ($enabled) {
    /* Preserve addresses from an older Host alias and live PF table during
       migration, assigning the configured default ban duration to any entry
       that does not already have expiry state. */
    $ini_file = '/usr/local/pfsense_abuseipdb/etc/pfsense_abuseipdb.ini';
    $ban_time = 86400;
    if (is_readable($ini_file)) {
        foreach (file($ini_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
            if (preg_match('/^ban_time=(\d+)$/', $line, $m)) {
                $ban_time = max(1, (int)$m[1]);
            }
        }
    }
    $now = time();
    $entries = [];
    if (is_readable($state_file)) {
        foreach (file($state_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
            $parts = preg_split('/\s+/', trim($line));
            $ip = $parts[0] ?? '';
            $expiry = isset($parts[1]) ? (int)$parts[1] : 0;
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && $expiry > $now) {
                $entries[$ip] = $expiry;
            }
        }
    }
    $live_ips = [];
    exec('/sbin/pfctl -t ' . escapeshellarg($alias_name) . ' -T show 2>/dev/null', $live_ips);
    foreach ($live_ips as $ip) {
        $ip = trim($ip);
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && $ip !== '127.0.0.1' && !isset($entries[$ip])) {
            $entries[$ip] = $now + $ban_time;
        }
    }
    foreach (preg_split('/\s+/', trim((string)($old_alias['address'] ?? ''))) as $ip) {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && !isset($entries[$ip])) {
            $entries[$ip] = $now + $ban_time;
        }
    }
    $state_lines = [];
    $feed_lines = [];
    foreach ($entries as $ip => $expiry) {
        $state_lines[] = $ip . ' ' . $expiry;
        $feed_lines[] = $ip;
    }
    if (!$feed_lines) {
        $feed_lines[] = '127.0.0.1';
    }
    @mkdir(dirname($state_file), 0755, true);
    @mkdir(dirname($alias_table_file), 0755, true);
    file_put_contents($state_file, $state_lines ? implode("\n", $state_lines) . "\n" : '', LOCK_EX);
    file_put_contents($feed_file, implode("\n", $feed_lines) . "\n", LOCK_EX);
    file_put_contents($alias_table_file, implode("\n", $feed_lines) . "\n", LOCK_EX);
    @chmod($feed_file, 0644);
    @chmod($alias_table_file, 0644);

    $urltable_alias = array(
        'name' => $alias_name,
        'type' => 'urltable',
        'address' => '',
        'url' => 'file://' . $feed_file,
        'updatefreq' => '1',
        'descr' => 'AbuseIPDB DDoS blocklist (managed by pfSense-pkg-abuseipdb)',
        'detail' => ''
    );
    if ($found) {
        $aliases[$alias_key] = array_merge($old_alias, $urltable_alias);
    } else {
        $aliases[] = $urltable_alias;
    }
    config_set_path('aliases/alias', $aliases);
}

/* Rules live under filter/rule (the filter section also carries separator
   and bypassstaticroutes keys). Normalize: a single rule comes back as a
   scalar. */
$rules = config_get_path('filter/rule', []);
if (!is_array($rules)) {
    $rules = ($rules !== null && $rules !== '') ? array($rules) : array();
}
$kept = array();
$rule_found = false;
foreach ($rules as $r) {
    if (($r['descr'] ?? '') === $rule_descr) {
        $rule_found = true;
        if ($enabled) {
            // Keep an existing managed rule in sync with the package setting.
            $r['interface'] = 'any';
            $kept[] = $r;
        }
        continue;
    }
    $kept[] = $r;
}
if ($enabled && !$rule_found) {
    $kept[] = array(
        'type' => 'block',
        'interface' => 'any',
        'ipprotocol' => 'inet',
        'source' => array('address' => $alias_name),
        'destination' => array('any' => ''),
        'descr' => $rule_descr,
        'floating' => 'yes',
        'quick' => 'yes',
        'direction' => 'any',
        'log' => '',
        'created' => array('time' => (string)time(), 'username' => 'pfSense-pkg-abuseipdb'),
        'tracker' => (string)mt_rand(1000000000, 9999999999)
    );
}
config_set_path('filter/rule', $kept);
write_config("AbuseIPDB protection " . ($enabled ? "enabled" : "disabled"));
filter_configure();
if ($enabled) {
    exec('/usr/local/pfsense_abuseipdb/bin/pfsense_abuseipdb_sync_blocklist.sh 2>&1', $sync_output, $sync_status);
    if ($sync_status !== 0) {
        fwrite(STDERR, "warning: initial URL Table sync failed: " . implode(' ', $sync_output) . "\n");
    }
}
echo "protection " . ($enabled ? "on" : "off") . ": alias + rule synced\n";
