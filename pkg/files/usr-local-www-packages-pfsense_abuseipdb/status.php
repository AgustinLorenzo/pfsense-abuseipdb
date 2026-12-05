<?php
/*
 * status.php
 *
 * Status page for the AbuseIPDB Watcher package. Split into
 * sub-views (Overview / Events / Blocked IPs / Service log) selectable via
 * the "view" URL parameter; the Activity-today counters link into the
 * filtered Events view.
 */
require_once("guiconfig.inc");
require_once("service-utils.inc");

$pgtitle = array(gettext("Services"), gettext("AbuseIPDB"), gettext("Status"));
include("head.inc");

$tab_array = array();
$tab_array[] = array(gettext("Status"), true, "/packages/pfsense_abuseipdb/status.php");
$tab_array[] = array(gettext("Reports"), false, "/packages/pfsense_abuseipdb/reports.php");
$tab_array[] = array(gettext("Settings"), false, "/packages/pfsense_abuseipdb/settings.php");
display_top_tabs($tab_array);

$script = '/usr/local/pfsense_abuseipdb/bin/pfsense_abuseipdb.sh';
$block_log = '/var/log/abuseipdb_block.log';
$service_log = '/var/log/pfsense_abuseipdb_service.log';

$running = is_service_running('pfsense_abuseipdb');

/* DDoS protection: blocked IPs (only when the toggle is on) */
$protection = '';
$detection_source = '';
$protection_mode = 'burst';
$ioc_daily_check_limit = 500;
$pkg_ini = '/usr/local/pfsense_abuseipdb/etc/pfsense_abuseipdb.ini';
if (file_exists($pkg_ini)) {
    foreach (file($pkg_ini, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $l) {
        if (preg_match('/^protection=(.*)$/', $l, $m)) {
            $protection = trim($m[1]);
        } elseif (preg_match('/^detection_source=(.*)$/', $l, $m)) {
            $detection_source = trim($m[1]);
        } elseif (preg_match('/^protection_mode=(.*)$/', $l, $m)) {
            $protection_mode = trim($m[1]);
        } elseif (preg_match('/^ioc_daily_check_limit=(\d+)$/', $l, $m)) {
            $ioc_daily_check_limit = max(1, (int)$m[1]);
        }
    }
}
$ioc_quota_used = 0;
$ioc_quota_day = gmdate('Y-m-d');
$ioc_quota_file = '/var/db/pfsense_abuseipdb_ioc_quota';
if (is_readable($ioc_quota_file)) {
    $quota_data = @file_get_contents($ioc_quota_file);
    $quota_line = is_string($quota_data) ? trim($quota_data) : '';
    if (preg_match('/^(\d{4}-\d{2}-\d{2})\s+(\d+)$/', $quota_line, $m) && $m[1] === $ioc_quota_day) {
        $ioc_quota_used = (int)$m[2];
    }
}
$ioc_quota_percent = min(100, (int)round(($ioc_quota_used / $ioc_daily_check_limit) * 100));
$ioc_quota_bar_class = ($ioc_quota_percent >= 90) ? 'progress-bar-danger' : (($ioc_quota_percent >= 75) ? 'progress-bar-warning' : 'progress-bar-success');
$detection_labels = array(
    'pf' => gettext('pf firewall block events (native)'),
    'suricata' => gettext('Suricata alert stream'),
);
$detection_label = $detection_labels[$detection_source] ?? gettext('Suricata alert stream');
$blocked = array();
if ($protection === 'yes') {
    exec("/sbin/pfctl -t abuseipdb_block -T show 2>/dev/null", $blocked);
    $blocked = array_values(array_filter(array_map('trim', $blocked), function ($ip) {
        return $ip !== '127.0.0.1';
    }));
}

/* Handle a deliberate removal from the managed pf table and expiry state. */
$blocked_notice = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'unblock') {
    $remove_ip = trim($_POST['ip'] ?? '');
    if (!function_exists('csrf_check_tokens') || !csrf_check_tokens($_POST['__csrf_magic'] ?? '')) {
        $blocked_notice = gettext('The form expired. Reload the page and try again.');
    } elseif (filter_var($remove_ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $state_file = '/var/db/pfsense_abuseipdb_blocks.list';
        if (is_readable($state_file) && is_writable($state_file)) {
            $kept_state = array();
            foreach (file($state_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $state_line) {
                $parts = preg_split('/\s+/', trim($state_line));
                if (($parts[0] ?? '') !== $remove_ip) {
                    $kept_state[] = $state_line;
                }
            }
            $state_tmp = $state_file . '.new';
            if (file_put_contents($state_tmp, $kept_state ? implode("\n", $kept_state) . "\n" : '', LOCK_EX) !== false && rename($state_tmp, $state_file)) {
                exec('/usr/local/pfsense_abuseipdb/bin/pfsense_abuseipdb_sync_blocklist.sh 2>&1', $sync_output, $sync_status);
                if ($sync_status === 0) {
                    $blocked_notice = sprintf(gettext('Removed %s from the block table.'), $remove_ip);
                    exec('/usr/bin/logger -t pfsense_abuseipdb ' . escapeshellarg('Manually unblocked ' . $remove_ip));
                } else {
                    $blocked_notice = sprintf(gettext('Could not update the URL Table after removing %s.'), $remove_ip);
                }
            } else {
                @unlink($state_tmp);
                $blocked_notice = sprintf(gettext('Could not update the expiry state for %s.'), $remove_ip);
            }
        } else {
            $blocked_notice = gettext('The blocklist state is unavailable or not writable.');
        }
    } else {
        $blocked_notice = gettext('Invalid IPv4 address.');
    }
    exec("/sbin/pfctl -t abuseipdb_block -T show 2>/dev/null", $blocked);
    $blocked = array_values(array_filter(array_map('trim', $blocked), function ($ip) {
        return $ip !== '127.0.0.1';
    }));
}

/* Clear every managed ban from both the expiry state and the live URL Table. */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'unblock_all') {
    if (!function_exists('csrf_check_tokens') || !csrf_check_tokens($_POST['__csrf_magic'] ?? '')) {
        $blocked_notice = gettext('The form expired. Reload the page and try again.');
    } else {
        $state_file = '/var/db/pfsense_abuseipdb_blocks.list';
        $state_tmp = $state_file . '.new';
        if (is_writable($state_file) && file_put_contents($state_tmp, '', LOCK_EX) !== false && rename($state_tmp, $state_file)) {
            exec('/usr/local/pfsense_abuseipdb/bin/pfsense_abuseipdb_sync_blocklist.sh 2>&1', $sync_output, $sync_status);
            if ($sync_status === 0) {
                $blocked_notice = gettext('All IPs were removed from the block table.');
                exec('/usr/bin/logger -t pfsense_abuseipdb ' . escapeshellarg('Manually unblocked all IPs'));
            } else {
                $blocked_notice = gettext('Could not update the URL Table after removing all IPs.');
            }
        } else {
            @unlink($state_tmp);
            $blocked_notice = gettext('The blocklist state is unavailable or not writable.');
        }
    }
    exec("/sbin/pfctl -t abuseipdb_block -T show 2>/dev/null", $blocked);
    $blocked = array_values(array_filter(array_map('trim', $blocked), function ($ip) {
        return $ip !== '127.0.0.1';
    }));
}

/* Use cached Lite API results for the ASN and country columns. */
$blocked_meta = array();
$ipinfo_token = '';
$ipinfo_enabled = false;
if (file_exists($pkg_ini)) {
    foreach (file($pkg_ini, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $l) {
        if (preg_match('/^ipinfo_token=(.*)$/', $l, $m)) {
            $ipinfo_token = trim($m[1]);
        } elseif (preg_match('/^show_ip_info=(.*)$/', $l, $m)) {
            $ipinfo_enabled = trim($m[1]) === 'yes';
        }
    }
}
$meta_cache_file = '/var/db/pfsense_abuseipdb_ipinfo_cache.json';
$meta_cache = array();
if (is_readable($meta_cache_file)) {
    $decoded_cache = json_decode(file_get_contents($meta_cache_file), true);
    if (is_array($decoded_cache)) {
        $meta_cache = $decoded_cache;
    }
}
$now = time();
foreach ($blocked as $blocked_ip) {
    $blocked_ip = trim($blocked_ip);
    if (!filter_var($blocked_ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        continue;
    }
    $blocked_meta[$blocked_ip] = array('asn' => '', 'as_name' => '', 'country' => '', 'reason' => '');
    if (isset($meta_cache[$blocked_ip]) && isset($meta_cache[$blocked_ip]['data']['as_name']) && ($now - (int)($meta_cache[$blocked_ip]['time'] ?? 0)) < 86400) {
        $blocked_meta[$blocked_ip] = array_merge($blocked_meta[$blocked_ip], $meta_cache[$blocked_ip]['data'] ?? array());
    } elseif ($ipinfo_enabled && $ipinfo_token !== '' && function_exists('curl_init')) {
        $ch = curl_init('https://api.ipinfo.io/lite/' . rawurlencode($blocked_ip));
        curl_setopt_array($ch, array(CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 2, CURLOPT_HTTPHEADER => array('Authorization: Bearer ' . $ipinfo_token)));
        $response = curl_exec($ch);
        $http_code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        $lookup = ($http_code === 200 && is_string($response)) ? json_decode($response, true) : null;
        if (is_array($lookup)) {
            $blocked_meta[$blocked_ip]['asn'] = (string)($lookup['asn'] ?? '');
            $blocked_meta[$blocked_ip]['as_name'] = (string)($lookup['as_name'] ?? '');
            $blocked_meta[$blocked_ip]['country'] = (string)($lookup['country'] ?? $lookup['country_code'] ?? '');
        }
        $meta_cache[$blocked_ip] = array('time' => $now, 'data' => $blocked_meta[$blocked_ip]);
    }
}
if (!empty($meta_cache)) {
    @file_put_contents($meta_cache_file, json_encode($meta_cache), LOCK_EX);
}
if (is_readable($block_log)) {
    $reason_lines = array();
    $detailed_reasons = array();
    $report_reasons = array();
    exec('/usr/bin/tail -n 5000 ' . escapeshellarg($block_log) . ' 2>/dev/null', $reason_lines);
    foreach ($reason_lines as $reason_line) {
        if (preg_match('/PROTECTED: banned (\d{1,3}(?:\.\d{1,3}){3}) for \d+s \((.*)\)/', $reason_line, $m) && isset($blocked_meta[$m[1]])) {
            $blocked_meta[$m[1]]['reason'] = $m[2];
        }
        if (preg_match('/Reporting IP: (\d{1,3}(?:\.\d{1,3}){3}) with comment: (.*)$/', $reason_line, $m) && isset($blocked_meta[$m[1]])) {
            /* Prefer the detailed report comment over the short ban trigger. */
            $report_reasons[$m[1]] = $m[2];
        }
        if (preg_match('/Blocked IP reason: (\d{1,3}(?:\.\d{1,3}){3}) with comment: (.*)$/', $reason_line, $m) && isset($blocked_meta[$m[1]])) {
            $detailed_reasons[$m[1]] = $m[2];
        }
    }
    foreach ($detailed_reasons as $blocked_ip => $detail) {
        $blocked_meta[$blocked_ip]['reason'] = $detail;
    }
    foreach ($report_reasons as $reported_ip => $report_reason) {
        $blocked_meta[$reported_ip]['reason'] = $report_reason;
    }
}

/* Sub-view selection */
$views = array('overview', 'events', 'blocked', 'log');
$view = $_GET['view'] ?? 'overview';
if (!in_array($view, $views, true)) {
    $view = 'overview';
}
$filter = $_GET['filter'] ?? '';
$filter_labels = array('reports' => gettext('AbuseIPDB reports'), 'errors' => gettext('errors'), 'xarf' => gettext('X-ARF results'));
if (!isset($filter_labels[$filter])) {
    $filter = '';
}

/* Event categories matched against the block log message text. Most
   specific needles first: "X-ARF Response:" contains "Response:". */
$event_patterns = array(
    'Reporting IP:' => array('info', 'reports'),
    'AbuseIPDB Confidence Score:' => array('info', ''),
    'X-ARF Response:' => array('info', 'xarf'),
    'Response:' => array('muted', ''),
    'ERROR' => array('error', 'errors'),
    'Trigger:' => array('muted', ''),
    'JSON is' => array('muted', '')
);

$events = array();
$today = date('Y-m-d');
$stats = array('reported' => 0, 'xarf_ok' => 0, 'errors' => 0);

if (file_exists($block_log)) {
    /* Widen the raw-line window when a filter is active: rarer buckets
       (X-ARF, errors) get crowded out of the first few hundred lines by
       far more frequent watcher/protect chatter, so a naive global cap
       would silently show fewer than 100 matching rows. */
    $tail_lines = ($filter !== '') ? 5000 : 300;
    exec("/usr/bin/tail -n " . $tail_lines . " " . escapeshellarg($block_log) . " 2>/dev/null", $lines);
    foreach (array_reverse($lines) as $line) {
        if (!preg_match('/^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) - (.*)$/', $line, $m)) {
            continue;
        }
        $type = 'other';
        $bucket = '';
        foreach ($event_patterns as $needle => $meta) {
            if (strpos($m[2], $needle) !== false) {
                $type = $meta[0];
                $bucket = $meta[1];
                break;
            }
        }
        if (substr($m[1], 0, 10) == $today) {
            if ($bucket == 'reports') {
                $stats['reported']++;
            }
            if ($bucket == 'xarf' && strpos($m[2], '"success"') !== false) {
                $stats['xarf_ok']++;
            }
            if ($type == 'error') {
                $stats['errors']++;
            }
        }
        /* Only count a row toward the displayed cap if it matches the
           active filter (or there is no filter) - otherwise unrelated
           lines fill the cap before 100 matching rows are ever found. */
        if ($filter !== '' && $bucket !== $filter) {
            continue;
        }
        $events[] = array('ts' => $m[1], 'class' => $type, 'bucket' => $bucket, 'msg' => $m[2]);
        if (count($events) >= 100) {
            break;
        }
    }
}
/* $events was collected newest-first (we walked the tailed lines in
   reverse) so the table shows the most recent event at the top. Do NOT
   array_reverse() here - that previously flipped it back to oldest-first,
   making the top row look like stale "last event" data. */

/* Theme-agnostic styling: inherit colors so both light and dark themes work. */
?>
<style>
	pre.abuseipdb-log {
		background: transparent;
		color: inherit;
		border: 1px solid currentColor;
		border-radius: 4px;
		overflow-wrap: anywhere;
		white-space: pre-wrap;
	}
	td.abuseipdb-error {
		font-weight: 700;
	}
	td.abuseipdb-muted,
	.abuseipdb-muted {
		opacity: 0.65;
	}
	a.abuseipdb-card, a.abuseipdb-card:hover {
		text-decoration: none;
		color: inherit;
	}
	.abuseipdb-stat-card {
		display: block;
		min-height: 78px;
		padding: 13px 8px;
		border: 1px solid rgba(127, 127, 127, 0.35);
		border-radius: 4px;
		text-align: center;
	}
	a.abuseipdb-card:hover .abuseipdb-stat-card {
		border-color: currentColor;
	}
	.abuseipdb-stat-card h3 {
		margin: 0 0 6px;
		font-size: 24px;
		font-weight: 600;
		line-height: 1.2;
	}
	.abuseipdb-stat-card span {
		display: block;
		font-size: 13px;
		line-height: 1.3;
	}
	.abuseipdb-quota-body {
		padding: 15px;
	}
	.abuseipdb-quota-value {
		font-size: 26px;
		font-weight: 700;
		line-height: 1.2;
	}
	.abuseipdb-quota-value small {
		font-size: 15px;
		font-weight: 400;
		opacity: 0.7;
	}
	.abuseipdb-quota-caption,
	.abuseipdb-quota-note {
		margin: 4px 0 0;
	}
	.abuseipdb-reason {
		min-width: 280px;
		max-width: 560px;
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.abuseipdb-quota-progress {
		height: 18px;
		margin: 5px 0 8px;
	}
</style>
<?php
$csrf_markup = '';
if (function_exists('csrf_get_tokens')) {
    $csrf_markup = '<input type="hidden" name="__csrf_magic" value="' . htmlspecialchars(csrf_get_tokens(), ENT_QUOTES) . '">';
}

/* Sub-view navigation (page reloads keep the auto-refresh parameters). */
$subtabs = array(
    'overview' => gettext('Overview'),
    'events' => gettext('Events'),
    'blocked' => gettext('Blocked IPs'),
    'log' => gettext('Service log')
);
?>
<ul class="nav nav-tabs">
<?php foreach ($subtabs as $vid => $vname): ?>
	<li<?= ($view === $vid) ? ' class="active"' : '' ?>><a href="status.php?view=<?= htmlspecialchars($vid) ?>"><?= htmlspecialchars($vname) ?></a></li>
<?php endforeach ?>
</ul>

<?php if ($view == 'overview'): ?>

<?php if (!$running): ?>
	<div class="alert alert-warning">
		<strong><?= gettext('The AbuseIPDB Watcher service is not running.') ?></strong>
		<?= gettext('Start it from') ?> <a href="status_services.php"><?= gettext('Status &gt; Services') ?></a>.
	</div>
<?php else: ?>
	<div class="alert alert-success">
		<strong><?= gettext('AbuseIPDB Watcher is running.') ?></strong>
		<span class="abuseipdb-muted">&middot; <?= gettext('Detection source') ?>: <?= htmlspecialchars($detection_label) ?></span>
	</div>
<?php endif; ?>

	<div class="panel panel-default">
		<div class="panel-heading"><h2 class="panel-title"><?= gettext('Activity today') ?></h2></div>
		<div class="panel-body">
			<div class="row">
				<div class="col-xs-6 col-md-3">
					<a class="abuseipdb-card" href="status.php?view=events&filter=reports">
						<div class="abuseipdb-stat-card">
							<h3><?= htmlspecialchars($stats['reported']) ?></h3>
							<span><?= gettext('AbuseIPDB reports filed') ?></span>
						</div>
					</a>
				</div>
				<div class="col-xs-6 col-md-3">
					<a class="abuseipdb-card" href="status.php?view=events&filter=xarf">
						<div class="abuseipdb-stat-card">
							<h3><?= htmlspecialchars($stats['xarf_ok']) ?></h3>
							<span><?= gettext('X-ARF reports accepted') ?></span>
						</div>
					</a>
				</div>
				<div class="col-xs-6 col-md-3">
					<a class="abuseipdb-card" href="status.php?view=events&filter=errors">
						<div class="abuseipdb-stat-card">
							<h3><?= htmlspecialchars($stats['errors']) ?></h3>
							<span><?= gettext('Errors today') ?></span>
						</div>
					</a>
				</div>
				<div class="col-xs-6 col-md-3">
					<a class="abuseipdb-card" href="status.php?view=blocked">
						<div class="abuseipdb-stat-card">
							<h3><?= htmlspecialchars(count($blocked)) ?></h3>
							<span><?= gettext('IPs banned (DDoS protection)') ?></span>
						</div>
					</a>
				</div>
			</div>
		</div>
	</div>

<?php if ($protection === 'yes' && in_array($protection_mode, array('ioc', 'both'), true)): ?>
	<div class="panel panel-default">
		<div class="panel-heading"><h2 class="panel-title"><?= gettext('AbuseIPDB IoC query quota (UTC today)') ?></h2></div>
		<div class="panel-body abuseipdb-quota-body">
			<div class="row">
				<div class="col-sm-3">
					<div class="abuseipdb-quota-value">
						<?= htmlspecialchars((string)$ioc_quota_used) ?> <small>/ <?= htmlspecialchars((string)$ioc_daily_check_limit) ?></small>
					</div>
					<p class="text-muted abuseipdb-quota-caption"><?= gettext('check attempts used') ?></p>
				</div>
				<div class="col-sm-9">
					<div class="clearfix">
						<span class="text-muted"><?= gettext('Daily API check limit') ?></span>
						<strong class="pull-right"><?= htmlspecialchars((string)$ioc_quota_percent) ?>%</strong>
					</div>
					<div class="progress abuseipdb-quota-progress">
						<div class="progress-bar <?= htmlspecialchars($ioc_quota_bar_class) ?>" role="progressbar" aria-valuenow="<?= htmlspecialchars((string)$ioc_quota_percent) ?>" aria-valuemin="0" aria-valuemax="100" style="width: <?= htmlspecialchars((string)$ioc_quota_percent) ?>%;"></div>
					</div>
					<p class="text-muted abuseipdb-quota-note"><?= gettext('Resets at 00:00 UTC. This counter includes this firewall only, not other clients using the same API key.') ?></p>
				</div>
			</div>
		</div>
	</div>
<?php endif; ?>

<?php elseif ($view == 'events'): ?>

	<div class="panel panel-default">
		<div class="panel-heading">
			<h2 class="panel-title">
<?php if ($filter !== ''): ?>
				<?= sprintf(gettext('Events: %1$s (last 100)'), $filter_labels[$filter]) ?>
				&mdash; <a href="status.php?view=events"><?= gettext('show all') ?></a>
<?php else: ?>
				<?= gettext('Recent events (block log)') ?>
<?php endif ?>
			</h2>
		</div>
		<div class="panel-body">
			<div class="table-responsive">
				<table class="table table-striped table-hover table-condensed">
					<thead>
						<tr>
							<th><?= gettext('Time') ?></th>
							<th><?= gettext('Event') ?></th>
						</tr>
					</thead>
					<tbody>
<?php /* $events is already filtered to the active bucket (if any) during
         collection above, so no further per-row filter check is needed
         here. */ $shown = 0; foreach ($events as $e): $shown++; ?>
						<tr>
							<td style="white-space: nowrap;"><?= htmlspecialchars($e['ts']) ?></td>
							<td class="<?= ($e['class'] == 'error') ? 'abuseipdb-error' : (($e['class'] == 'muted') ? 'abuseipdb-muted' : '') ?>">
								<?= htmlspecialchars($e['msg']) ?>
							</td>
						</tr>
<?php endforeach; if ($shown === 0): ?>
						<tr><td colspan="2" class="text-muted"><?= gettext('No matching events in the recent log window.') ?></td></tr>
<?php endif ?>
					</tbody>
				</table>
			</div>
		</div>
	</div>

<?php elseif ($view == 'blocked'): ?>

<?php if ($protection !== 'yes'): ?>
	<div class="alert alert-info">
		<?= gettext('DDoS protection is disabled. Enable it under Settings > Protection.') ?>
	</div>
<?php else: ?>
	<div class="panel panel-default">
		<div class="panel-heading"><h2 class="panel-title"><?= gettext('DDoS protection - blocked IPs') ?> (<?= count($blocked) ?>)</h2></div>
		<div class="panel-body">
<?php if ($blocked_notice !== ''): ?>
			<div class="alert alert-info"><?= htmlspecialchars($blocked_notice) ?></div>
<?php endif ?>
<?php if (empty($blocked)): ?>
			<p class="text-muted"><?= gettext('Block table is empty.') ?></p>
<?php else: ?>
			<form method="post" action="status.php?view=blocked" style="margin-bottom: 15px;">
				<?= $csrf_markup ?>
				<input type="hidden" name="action" value="unblock_all">
				<button type="submit" class="btn btn-danger" onclick="return confirm('<?= htmlspecialchars(gettext('Remove all IPs from the block table?'), ENT_QUOTES) ?>');"><?= gettext('Remove all') ?></button>
			</form>
			<div class="table-responsive">
				<table class="table table-striped table-hover table-condensed">
					<thead><tr>
						<th><?= gettext('IP address') ?></th>
						<th><?= gettext('ASN / Organization') ?></th>
						<th><?= gettext('Country') ?></th>
						<th><?= gettext('Reason') ?></th>
						<th><?= gettext('Action') ?></th>
					</tr></thead>
					<tbody>
<?php foreach ($blocked as $blocked_ip): $blocked_ip = trim($blocked_ip); if (!isset($blocked_meta[$blocked_ip])) { continue; } ?>
						<tr>
							<td><?= htmlspecialchars($blocked_ip) ?></td>
							<td><?php
                                $asn_label = $blocked_meta[$blocked_ip]['asn'];
                                if ($blocked_meta[$blocked_ip]['as_name'] !== '') {
                                    $asn_label .= ($asn_label !== '' ? ' - ' : '') . $blocked_meta[$blocked_ip]['as_name'];
                                }
                                echo htmlspecialchars($asn_label ?: gettext('Unavailable'));
                            ?></td>
							<td><?= htmlspecialchars($blocked_meta[$blocked_ip]['country'] ?: gettext('Unavailable')) ?></td>
							<td class="abuseipdb-reason"><?= htmlspecialchars($blocked_meta[$blocked_ip]['reason'] ?: gettext('Unknown')) ?></td>
							<td>
								<form method="post" action="status.php?view=blocked" style="display:inline;">
									<?= $csrf_markup ?>
									<input type="hidden" name="action" value="unblock">
									<input type="hidden" name="ip" value="<?= htmlspecialchars($blocked_ip) ?>">
									<button type="submit" class="btn btn-xs btn-danger" onclick="return confirm('<?= htmlspecialchars(gettext('Remove this IP from the block table?'), ENT_QUOTES) ?>');"><?= gettext('Remove') ?></button>
								</form>
							</td>
						</tr>
<?php endforeach ?>
					</tbody>
				</table>
			</div>
<?php endif ?>
		</div>
	</div>
<?php endif ?>

<?php elseif ($view == 'log'): ?>

	<div class="panel panel-default">
		<div class="panel-heading"><h2 class="panel-title"><?= gettext('Service log tail') ?></h2></div>
		<div class="panel-body">
			<pre class="abuseipdb-log"><?= htmlspecialchars(implode("\n", array_slice(explode("\n", shell_exec("tail -n 40 " . escapeshellarg($service_log) . " 2>/dev/null")), -40))) ?></pre>
		</div>
	</div>

<?php endif ?>

<script>
	setTimeout(function() { location.reload(); }, 60000);
</script>

<?php include("foot.inc");
