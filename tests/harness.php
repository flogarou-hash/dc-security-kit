<?php
// Banc de test : WordPress simulé autour de DC Security Kit.
error_reporting(E_ALL);
ini_set('display_errors', '1');

$root = sys_get_temp_dir() . '/dcsk-site-' . getmypid();
@mkdir($root);
define('ABSPATH', $root . '/');
define('WPINC', 'wp-includes');
define('WP_CONTENT_DIR', $root . '/wp-content');
define('WP_PLUGIN_DIR', WP_CONTENT_DIR . '/plugins');
define('WPMU_PLUGIN_DIR', WP_CONTENT_DIR . '/mu-plugins');
define('WP_LANG_DIR', WP_CONTENT_DIR . '/languages');
define('MINUTE_IN_SECONDS', 60);
define('HOUR_IN_SECONDS', 3600);
define('DAY_IN_SECONDS', 86400);
define('WEEK_IN_SECONDS', 604800);

function mk($rel, $content = 'x') {
	$f = ABSPATH . $rel;
	@mkdir(dirname($f), 0777, true);
	file_put_contents($f, $content);
}
foreach (array('index.php', 'wp-login.php', 'wp-config.php', '.htaccess', 'wp-admin/index.php', 'wp-includes/version.php',
	'wp-content/index.php', 'wp-content/plugins/akismet/akismet.php', 'wp-content/plugins/fusion-builder/fusion-builder.php',
	'wp-content/themes/Avada/style.css', 'wp-content/mu-plugins/dc-security-kit.php', 'wp-content/languages/fr_FR.mo',
	'wp-content/uploads/2026/12/photo.jpg', 'wp-content/uploads/smush/index.php', 'wp-content/uploads/cache/wpml/twig/a.php') as $f) {
	mk($f, "<?php // $f");
}
mk('wp-content/plugins/fusion-builder/fusion-builder.php', "<?php\n/*\n * Version: 3.17.1\n */");
mk('wp-content/themes/Avada/style.css', "/*\nVersion: 7.17.1\n*/");

// --- Fonctions WordPress simulées ---
$GLOBALS['opts'] = array();
$GLOBALS['trans'] = array();
$GLOBALS['mails'] = array();
$GLOBALS['hooks'] = array();
function add_action($h, $cb, $p = 10, $a = 1) { $GLOBALS['hooks'][$h][] = $cb; }
function add_filter($h, $cb, $p = 10, $a = 1) { $GLOBALS['hooks'][$h][] = $cb; }
function remove_action() {}
function remove_filter() {}
function do_action_test($h, ...$args) { foreach ($GLOBALS['hooks'][$h] ?? array() as $cb) { call_user_func_array($cb, $args); } }
function get_option($k, $d = false) { return array_key_exists($k, $GLOBALS['opts']) ? $GLOBALS['opts'][$k] : $d; }
function add_option($k, $v) { $GLOBALS['opts'][$k] = $v; }
function update_option($k, $v) { $GLOBALS['opts'][$k] = $v; }
function get_transient($k) { return $GLOBALS['trans'][$k] ?? false; }
function set_transient($k, $v) { $GLOBALS['trans'][$k] = $v; }
function delete_transient($k) { unset($GLOBALS['trans'][$k]); }
function get_site_transient() { return false; }
function wp_mail($to, $s, $b) { $GLOBALS['mails'][] = array($s, $b); return true; }
function home_url($p = '') { return 'https://exemple.test' . $p; }
function site_url($p = '') { return home_url($p); }
function admin_url($p = '') { return home_url('/wp-admin/' . $p); }
function wp_parse_url($u, $c = -1) { return parse_url($u, $c); }
function wp_date($f, $t = null) { return date($f, $t ?? time()); }
function wp_json_encode($v) { return json_encode($v); }
function maybe_unserialize($v) { return is_string($v) && @unserialize($v) !== false ? unserialize($v) : $v; }
function is_admin() { return false; }
function is_user_logged_in() { return false; }
function current_user_can() { return false; }
function wp_get_current_user() { return new class { function exists() { return false; } }; }
function sanitize_text_field($s) { return $s; }
function wp_unslash($s) { return $s; }
function wp_next_scheduled() { return false; }
function wp_schedule_event() {}
function wp_get_upload_dir() { return array('basedir' => WP_CONTENT_DIR . '/uploads'); }
function get_theme_root() { return WP_CONTENT_DIR . '/themes'; }
function get_file_data($f) { preg_match('/Version:\s*([0-9.]+)/', file_get_contents($f), $m); return array('Version' => $m[1] ?? ''); }
function wp_get_theme($n) {
	return new class($n) {
		private $n; function __construct($n) { $this->n = $n; }
		function exists() { return is_file(get_theme_root() . '/' . $this->n . '/style.css'); }
		function get($k) { preg_match('/Version:\s*([0-9.]+)/', file_get_contents(get_theme_root() . '/' . $this->n . '/style.css'), $m); return $m[1] ?? ''; }
	};
}
function wp_remote_post() {}
function wp_rand($a, $b) { return $a; }
class WP_Error { function __construct() {} }

// $wpdb simulé : administrateurs et plugins actifs.
$GLOBALS['db_admins'] = array((object) array('ID' => 1, 'user_login' => 'florian', 'user_email' => 'florian@digitalcorner.me'));
$GLOBALS['db_active'] = array('akismet/akismet.php', 'fusion-builder/fusion-builder.php');
class FakeWpdb {
	public $users = 'wp_users', $usermeta = 'wp_usermeta', $options = 'wp_options';
	function get_blog_prefix() { return 'wp_'; }
	function esc_like($s) { return $s; }
	function prepare($q, ...$a) { return array($q, $a); }
	function get_results($p) { return $GLOBALS['db_admins']; }
	function get_var($p) {
		$name = $p[1][0];
		if ($name === 'active_plugins') { return serialize($GLOBALS['db_active']); }
		if ($name === 'users_can_register') { return '0'; }
		if ($name === 'default_role') { return 'subscriber'; }
		return null;
	}
}
$GLOBALS['wpdb'] = new FakeWpdb();

require __DIR__ . '/../dc-security-kit.php';

// --- Scénarios ---
$ok = 0; $ko = 0;
function check($label, $cond) { global $ok, $ko; echo ($cond ? '  OK   ' : '  ECHEC ') . $label . "\n"; $cond ? $ok++ : $ko++; }
function pending() { $s = get_option('dcsk_state'); return $s['pending'] ?? array(); }
function rescan() { delete_transient('dcsk_lock'); return DC_Security_Kit::run_scan(); }

echo "1. Premier scan (référence)\n";
$r = rescan();
check('référence initiale créée', !empty($r['initial']) && $r['files'] > 5);
check('mail d\'activation envoyé', strpos(end($GLOBALS['mails'])[0], 'Activé') !== false);
check('blocage PHP ajouté dans uploads/.htaccess', strpos((string) @file_get_contents(WP_CONTENT_DIR . '/uploads/.htaccess'), 'DC-NO-PHP') !== false);

echo "2. Second scan sans changement\n";
sleep(1);
$n = count($GLOBALS['mails']);
rescan();
$p = pending();
check('aucune anomalie', empty($p['files']) && empty($p['issues']));
check('aucun mail', count($GLOBALS['mails']) === $n);

echo "3. Attaque : plugin modifié par FTP, webshell, admin en base, plugin activé en base\n";
sleep(1);
file_put_contents(WP_PLUGIN_DIR . '/akismet/akismet.php', '<?php eval($_POST[x]);');
touch(WP_PLUGIN_DIR . '/akismet/akismet.php', strtotime('2024-09-02')); // date falsifiée
mk('wp-content/plugins/wp-cache-optimizer/index.php', '<?php // backdoor');
mk('wp-content/uploads/56cb7f86d3758d1d-30.php', '<?php // webshell');
mk('wp-xmlpre.php', '<?php @include_once("wp-includes/theme-pre.json");');
$GLOBALS['db_admins'][] = (object) array('ID' => 2, 'user_login' => 'admingoole0104@goole.com', 'user_email' => 'admingoole0104@goole.com');
$GLOBALS['db_active'][] = 'wp-cache-optimizer/index.php';
rescan();
$p = pending();
check('fichier akismet modifié détecté malgré la date falsifiée', ($p['files']['plugins/akismet/akismet.php'] ?? '') === 'modifié');
check('nouveau plugin détecté', isset($p['files']['plugins/wp-cache-optimizer/index.php']));
check('fichier racine inconnu détecté', isset($p['files']['core/wp-xmlpre.php']));
check('webshell dans uploads détecté', isset($p['issues']['up:uploads/56cb7f86d3758d1d-30.php']));
check('admin ajouté en base détecté', isset($p['issues']['admin:2']));
check('plugin activé en base détecté', isset($p['issues']['active:wp-cache-optimizer/index.php']));
check('cache twig WPML ignoré', !isset($p['issues']['up:uploads/cache/wpml/twig/a.php']));
$last = end($GLOBALS['mails']);
check('mail d\'alerte envoyé', strpos($last[0], 'ALERTE') !== false);

echo "4. Pas de mail en double au scan suivant\n";
$n = count($GLOBALS['mails']);
rescan();
check('pas de nouveau mail (même anomalie)', count($GLOBALS['mails']) === $n);

echo "5. Validation de l'état actuel\n";
DC_Security_Kit::accept_all('test');
rescan();
$p = pending();
check('plus aucune anomalie après validation', empty($p['files']) && empty($p['issues']));

echo "6. Mise à jour normale d'un plugin (processus WordPress)\n";
sleep(1);
file_put_contents(WP_PLUGIN_DIR . '/fusion-builder/fusion-builder.php', "<?php\n/*\n * Version: 3.17.2\n */");
mk('wp-content/plugins/fusion-builder/new-file.php', '<?php');
$up = new stdClass(); $up->result = array();
DC_Security_Kit::on_upgrade_complete($up, array('type' => 'plugin', 'action' => 'update', 'plugins' => array('fusion-builder/fusion-builder.php')));
rescan();
$p = pending();
check('mise à jour acceptée automatiquement', empty($p['files']));

echo "7. Mise à jour du core\n";
sleep(1);
file_put_contents(ABSPATH . 'wp-includes/version.php', '<?php $wp_version = "7.3";');
file_put_contents(ABSPATH . 'wp-login.php', '<?php // new');
DC_Security_Kit::on_upgrade_complete($up, array('type' => 'core', 'action' => 'update'));
mk('wp-evil.php', '<?php');  // nom proche du core, mais pas dans la liste
rescan();
$p = pending();
check('fichiers du core acceptés', !isset($p['files']['core/wp-includes/version.php']) && !isset($p['files']['core/wp-login.php']));
check('fichier racine inconnu ajouté pendant la mise à jour : détecté', isset($p['files']['core/wp-evil.php']));
$n2=count($p['files']);
sleep(1); file_put_contents(WP_PLUGIN_DIR . '/fusion-builder/new-file.php', '<?php // plus tard');
rescan(); $p=pending();
check('modification après le scan de mise à jour : détectée (acceptation à usage unique)', isset($p['files']['plugins/fusion-builder/new-file.php']));

echo "8. Version vulnérable\n";
DC_Security_Kit::accept_all('test');
mk('wp-content/themes/Avada/style.css', "/*\nVersion: 7.15.3\n*/");
DC_Security_Kit::accept_all('test');
rescan();
$p = pending();
check('Avada 7.15.3 signalé', isset($p['issues']['vuln:Avada']));

echo "9. Mise à jour du kit lui-même\n";
mk('wp-content/themes/Avada/style.css', "/*\nVersion: 7.17.1\n*/");
DC_Security_Kit::accept_all('test');
$s = get_option('dcsk_state'); $s['kit_version'] = '1.9.0'; update_option('dcsk_state', $s);
sleep(1);
file_put_contents(WPMU_PLUGIN_DIR . '/dc-security-kit.php', '<?php // v2');
rescan();
$p = pending();
check('nouvelle version du kit acceptée', !isset($p['files']['mu-plugins/dc-security-kit.php']));

echo "9b. Journaux WPML ignorés\n";
DC_Security_Kit::accept_all('test');
mk('wp-content/languages/wpml/joblog/request_1.complete.ndjson', '{}');
mk('wp-content/languages/wpml/other.ndjson', '{}');
rescan(); $p = pending();
check('journaux .ndjson WPML ignorés', empty($p['files']));
mk('wp-content/languages/wpml/evil.php', '<?php');
rescan(); $p = pending();
check('PHP dans languages toujours détecté', isset($p['files']['languages/wpml/evil.php']));

echo "9c. Fichier devenu exclu retiré de la référence sans alerte\n";
DC_Security_Kit::accept_all('test');
$b = get_option('dcsk_baseline'); $m = unserialize(gzinflate(base64_decode(substr($b, 2))));
$m['files']['languages/wpml/joblog/vieux.complete.ndjson'] = '1:1:1';
update_option('dcsk_baseline', 'z:' . base64_encode(gzdeflate(serialize($m), 6)));
rescan(); $p = pending();
check('ancien journal exclu non signalé comme supprimé', empty($p['files']));

echo "10. Rapport hebdomadaire\n";
$n = count($GLOBALS['mails']);
DC_Security_Kit::weekly_report();
check('rapport hebdo envoyé', count($GLOBALS['mails']) === $n + 1 && strpos(end($GLOBALS['mails'])[0], 'Rapport hebdo') !== false);

echo "11. Vérification des versions signées\n";
$kp = sodium_crypto_sign_keypair();
$sk = sodium_crypto_sign_secretkey($kp);
$pk = base64_encode(sodium_crypto_sign_publickey($kp));
$code = "<?php\ndefine('DCSK_VERSION', '9.0.0');\n";
$sha = hash('sha256', $code);
$meta = array('version' => '9.0.0', 'sha256' => $sha, 'signature' => base64_encode(sodium_crypto_sign_detached("DCSK\n9.0.0\n" . $sha, $sk)));
check('version signée valide acceptée', DC_Security_Kit::verify_release($meta, $code, '2.1.0', $pk) === true);
check('fichier modifié refusé', DC_Security_Kit::verify_release($meta, $code . '// backdoor', '2.1.0', $pk) !== true);
$other = base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair()));
check('signature d\'une autre clé refusée', DC_Security_Kit::verify_release($meta, $code, '2.1.0', $other) !== true);
check('retour à une version antérieure refusé', DC_Security_Kit::verify_release($meta, $code, '9.0.0', $pk) !== true);
$fake = $meta; $fake['sha256'] = hash('sha256', $code . 'x');
check('manifeste falsifié refusé', DC_Security_Kit::verify_release($fake, $code . 'x', '2.1.0', $pk) !== true);

echo "\nRésultat : $ok OK, $ko échec(s)\n";
echo "\n--- Exemple de mail d'alerte (scénario 3) ---\n";
foreach ($GLOBALS['mails'] as $m) { if (strpos($m[0], 'ALERTE') !== false) { echo $m[0] . "\n\n" . $m[1] . "\n"; break; } }
exec('rm -rf ' . escapeshellarg($root));
exit($ko ? 1 : 0);
