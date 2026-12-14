<?php
/**
 * Plugin Name: DC Security Kit
 * Description: Durcissement et surveillance de sécurité WordPress (intégrité des fichiers, administrateurs, plugins, uploads, alertes).
 * Version: 2.1.1
 * Author: Digital Corner
 * Author URI: https://digitalcorner.me
 *
 * Installation : déposer ce fichier dans wp-content/mu-plugins/ sur un site SAIN.
 * Le premier scan enregistre l'état actuel comme référence.
 *
 * Réglages optionnels dans wp-config.php (avant "That's all, stop editing") :
 *   define('DCSK_EMAIL', 'florian@digitalcorner.me');      // destinataire des alertes
 *   define('DCSK_FROM', 'alertes@mondomaine.fr');           // expéditeur des alertes (par défaut : wordpress@domaine-du-site)
 *   define('DCSK_DISCORD_WEBHOOK', 'https://discord.com/api/webhooks/...');
 *   define('DCSK_ALLOW_XMLRPC', true);        // si Jetpack ou une appli a besoin de XML-RPC
 *   define('DCSK_ALLOW_REGISTRATION', true);  // si le site doit autoriser l'inscription WordPress
 *   define('DCSK_HEADERS', false);            // désactiver les en-têtes de sécurité
 *   define('DCSK_HSTS', false);               // désactiver HSTS
 *   define('DCSK_LOGIN_LOCKOUT', false);      // désactiver le blocage après échecs de connexion
 *   define('DCSK_BLOCK_ADMIN_CREATION', false); // ne plus bloquer, seulement alerter
 *   define('DCSK_AUTO_UPDATE', false);        // désactiver la mise à jour automatique signée
 *
 * WP-CLI : wp dcsk status | wp dcsk scan | wp dcsk accept | wp dcsk test | wp dcsk update
 */

if (!defined('ABSPATH')) {
	exit;
}
if (defined('DCSK_VERSION')) {
	return;
}
define('DCSK_VERSION', '2.1.1');

final class DC_Security_Kit {

	const OPT_BASELINE = 'dcsk_baseline';
	const OPT_STATE    = 'dcsk_state';
	const OPT_LOG      = 'dcsk_log';
	const OPT_ACCEPT   = 'dcsk_accept';
	const CRON_SCAN    = 'dcsk_scan';
	const CRON_WEEKLY  = 'dcsk_weekly';
	const CRON_UPDATE  = 'dcsk_update';

	/** Mise à jour automatique : adresse de publication et clé publique de vérification. */
	const UPDATE_BASE = 'https://github.com/flogarou-hash/dc-security-kit/releases/latest/download/';
	const PUBLIC_KEY  = 'LM1a+B6efSTLsWVUc52ePhAVeO/6A2pacYCp00Pihls=';

	/** Versions minimales sûres (failles critiques connues). */
	const MIN_VERSIONS = array(
		'theme:Avada'           => '7.16.3',
		'plugin:fusion-builder' => '3.16.1',
	);

	/** Extensions exécutables interdites dans uploads. */
	const EXEC_EXT = array('php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'pht', 'phps', 'phar', 'shtml', 'cgi', 'pl');

	/** Dossiers ignorés dans les dossiers surveillés. */
	const SKIP_DIRS = array('.git', 'cache', 'node_modules', 'joblog');

	/** Fichiers ignorés (temporaires ou journaux). */
	const SKIP_FILES = array('.maintenance', 'error_log', 'php_errorlog', '.DS_Store');

	private static $upgrading = false;

	/* =========================================================
	 * Démarrage
	 * ======================================================= */

	public static function init() {
		self::hardening();

		// Surveillance par événements.
		add_action('activated_plugin', array(__CLASS__, 'on_plugin_activated'), 10, 2);
		add_action('deactivated_plugin', array(__CLASS__, 'on_plugin_deactivated'), 10, 2);
		add_action('deleted_plugin', array(__CLASS__, 'on_plugin_deleted'), 10, 2);
		add_action('deleted_theme', array(__CLASS__, 'on_theme_deleted'), 10, 2);
		add_action('switch_theme', array(__CLASS__, 'on_switch_theme'), 10, 1);
		add_filter('upgrader_pre_install', array(__CLASS__, 'on_upgrade_start'), 10, 1);
		add_action('upgrader_process_complete', array(__CLASS__, 'on_upgrade_complete'), 10, 2);
		add_action('set_user_role', array(__CLASS__, 'on_set_user_role'), 10, 3);
		add_action('add_user_role', array(__CLASS__, 'on_add_user_role'), 10, 2);
		add_filter('update_user_metadata', array(__CLASS__, 'guard_capabilities_meta'), 10, 4);
		add_filter('add_user_metadata', array(__CLASS__, 'guard_capabilities_meta'), 10, 4);
		add_action('wp_login', array(__CLASS__, 'on_login'), 10, 2);
		add_action('updated_option', array(__CLASS__, 'on_option_updated'), 10, 3);
		add_action('wp_create_application_password', array(__CLASS__, 'on_app_password'), 10, 2);
		add_action('profile_update', array(__CLASS__, 'on_profile_update'), 10, 2);

		// Planification.
		add_action(self::CRON_SCAN, array(__CLASS__, 'run_scan'));
		add_action(self::CRON_WEEKLY, array(__CLASS__, 'weekly_report'));
		add_action(self::CRON_UPDATE, array(__CLASS__, 'check_update'));
		add_action('init', array(__CLASS__, 'schedule'));

		// Administration.
		if (is_admin()) {
			add_action('admin_menu', array(__CLASS__, 'admin_menu'));
			add_action('admin_notices', array(__CLASS__, 'admin_notice'));
			add_action('admin_post_dcsk_action', array(__CLASS__, 'admin_action'));
		}

		if (defined('WP_CLI') && WP_CLI && class_exists('WP_CLI')) {
			WP_CLI::add_command('dcsk', 'DC_Security_Kit_CLI');
		}
	}

	public static function schedule() {
		if (!wp_next_scheduled(self::CRON_SCAN)) {
			wp_schedule_event(time() + 120, 'hourly', self::CRON_SCAN);
		}
		if (!wp_next_scheduled(self::CRON_WEEKLY)) {
			wp_schedule_event(time() + DAY_IN_SECONDS, 'weekly', self::CRON_WEEKLY);
		}
		if (self::flag('DCSK_AUTO_UPDATE', true) && !wp_next_scheduled(self::CRON_UPDATE)) {
			// Heure aléatoire pour étaler les téléchargements entre les sites.
			wp_schedule_event(time() + wp_rand(600, 6 * HOUR_IN_SECONDS), 'daily', self::CRON_UPDATE);
		}
	}

	private static function flag($name, $default) {
		return defined($name) ? (bool) constant($name) : $default;
	}

	/* =========================================================
	 * Durcissement
	 * ======================================================= */

	private static function hardening() {
		if (!defined('DISALLOW_FILE_EDIT')) {
			define('DISALLOW_FILE_EDIT', true);
		}

		// Version de WordPress masquée.
		remove_action('wp_head', 'wp_generator');
		add_filter('the_generator', '__return_empty_string');

		// XML-RPC.
		if (!self::flag('DCSK_ALLOW_XMLRPC', false)) {
			add_filter('xmlrpc_enabled', '__return_false');
			add_filter('xmlrpc_methods', '__return_empty_array');
			add_filter('wp_headers', function ($headers) {
				unset($headers['X-Pingback']);
				return $headers;
			});
			if (defined('XMLRPC_REQUEST') && XMLRPC_REQUEST) {
				status_header(403);
				exit('XML-RPC désactivé.');
			}
		}

		// Inscriptions et rôle par défaut.
		if (!self::flag('DCSK_ALLOW_REGISTRATION', false)) {
			add_filter('pre_option_users_can_register', function () {
				return '0';
			});
		}
		add_filter('option_default_role', function ($role) {
			$privileged = array('administrator', 'editor', 'author', 'shop_manager');
			return in_array($role, $privileged, true) ? 'subscriber' : $role;
		});

		// Énumération des utilisateurs.
		add_action('template_redirect', function () {
			if (!is_user_logged_in() && isset($_GET['author']) && preg_match('/^\d+$/', (string) $_GET['author'])) {
				wp_safe_redirect(home_url('/'), 301);
				exit;
			}
		});
		add_filter('rest_endpoints', function ($endpoints) {
			if (!is_user_logged_in()) {
				foreach (array_keys($endpoints) as $route) {
					if (strpos($route, '/wp/v2/users') === 0) {
						unset($endpoints[$route]);
					}
				}
			}
			return $endpoints;
		});
		add_filter('oembed_response_data', function ($data) {
			unset($data['author_name'], $data['author_url']);
			return $data;
		});

		// Message d'erreur de connexion générique (ne révèle pas si l'identifiant existe).
		add_filter('authenticate', function ($user) {
			if (is_wp_error($user) && array_intersect($user->get_error_codes(), array('invalid_username', 'invalid_email', 'incorrect_password'))) {
				return new WP_Error('authentication_failed', '<strong>Erreur</strong> : identifiant ou mot de passe incorrect.');
			}
			return $user;
		}, 99, 1);

		// Limitation des tentatives de connexion (10 échecs = 15 min de blocage par IP).
		if (self::flag('DCSK_LOGIN_LOCKOUT', true)) {
			add_action('wp_login_failed', function () {
				$key   = 'dcsk_lf_' . md5(self::ip());
				$count = (int) get_transient($key) + 1;
				set_transient($key, $count, 15 * MINUTE_IN_SECONDS);
				if ($count === 10) {
					self::log('warning', 'IP bloquée 15 min après 10 échecs de connexion : ' . self::ip());
				}
			});
			add_filter('authenticate', function ($user, $username) {
				if (!empty($username) && (int) get_transient('dcsk_lf_' . md5(self::ip())) >= 10) {
					return new WP_Error('dcsk_locked', '<strong>Erreur</strong> : trop de tentatives. Réessayez dans 15 minutes.');
				}
				return $user;
			}, 30, 2);
		}

		// En-têtes de sécurité (front).
		if (self::flag('DCSK_HEADERS', true)) {
			add_action('send_headers', function () {
				if (headers_sent()) {
					return;
				}
				header('X-Content-Type-Options: nosniff');
				header('X-Frame-Options: SAMEORIGIN');
				header('Referrer-Policy: strict-origin-when-cross-origin');
				header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
				if (is_ssl() && self::flag('DCSK_HSTS', true)) {
					header('Strict-Transport-Security: max-age=15552000');
				}
			});
		}
	}

	/* =========================================================
	 * Outils
	 * ======================================================= */

	public static function ip() {
		$ip = isset($_SERVER['REMOTE_ADDR']) ? (string) $_SERVER['REMOTE_ADDR'] : 'CLI';
		return preg_replace('/[^0-9a-fA-F:.]/', '', $ip) ?: 'CLI';
	}

	/** Regroupe les IPv6 par /64 pour éviter les fausses alertes (adresses temporaires). */
	private static function ip_group($ip) {
		if (strpos($ip, ':') !== false && function_exists('inet_pton') && @inet_pton($ip) !== false) {
			$parts = explode(':', strtolower($ip));
			return implode(':', array_slice($parts, 0, 4)) . '::/64';
		}
		return $ip;
	}

	private static function who() {
		if (defined('WP_CLI') && WP_CLI) {
			return 'WP-CLI';
		}
		if (defined('DOING_CRON') && DOING_CRON) {
			return 'tâche planifiée WordPress';
		}
		$u = function_exists('wp_get_current_user') ? wp_get_current_user() : null;
		return ($u && $u->exists()) ? $u->user_login : 'visiteur non connecté';
	}

	private static function context() {
		$ua = isset($_SERVER['HTTP_USER_AGENT']) ? substr(sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])), 0, 180) : '-';
		$uri = isset($_SERVER['REQUEST_URI']) ? substr(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])), 0, 180) : '-';
		return "Par : " . self::who() . "\nIP : " . self::ip() . "\nRequête : " . $uri . "\nNavigateur : " . $ua;
	}

	private static function get($opt, $default = array()) {
		$v = get_option($opt, $default);
		return is_array($v) ? $v : $default;
	}

	private static function put($opt, $value) {
		if (get_option($opt, null) === null) {
			add_option($opt, $value, '', 'no');
		} else {
			update_option($opt, $value, false);
		}
	}

	public static function log($level, $message) {
		$log = self::get(self::OPT_LOG);
		array_unshift($log, array('t' => time(), 'l' => $level, 'm' => $message));
		self::put(self::OPT_LOG, array_slice($log, 0, 200));
	}

	/**
	 * Alerte : journalisée, et envoyée immédiatement si le niveau est critical ou warning.
	 */
	public static function alert($level, $subject, $body, $dedupe = null) {
		self::log($level, $subject);
		if ($level === 'info') {
			return;
		}
		if ($dedupe) {
			$dk = 'dcsk_d_' . md5($dedupe);
			if (get_transient($dk)) {
				return;
			}
			set_transient($dk, 1, HOUR_IN_SECONDS);
		}
		// Plafond anti-inondation : 20 messages par heure.
		$count = (int) get_transient('dcsk_mailcount');
		if ($count >= 20) {
			return;
		}
		set_transient('dcsk_mailcount', $count + 1, HOUR_IN_SECONDS);

		$host  = wp_parse_url(home_url(), PHP_URL_HOST);
		$tag   = $level === 'critical' ? 'ALERTE' : 'Attention';
		$title = '[DC Security] ' . $tag . ' ' . $host . ' : ' . $subject;
		$text  = $body . "\n\n---\nSite : " . home_url() . "\nDate : " . wp_date('d/m/Y H:i:s') . "\nDC Security Kit " . DCSK_VERSION;

		self::send($title, $text);
	}

	private static function send($title, $text) {
		$to = defined('DCSK_EMAIL') ? DCSK_EMAIL : 'florian@digitalcorner.me';
		if (function_exists('wp_mail')) {
			// Expéditeur valide, y compris l'adresse technique (enveloppe) : indispensable en WP-CLI et sur certains hébergements.
			$from = defined('DCSK_FROM') ? DCSK_FROM : 'wordpress@' . preg_replace('/^www\./', '', (string) wp_parse_url(home_url(), PHP_URL_HOST));
			$set_from = function () use ($from) {
				return $from;
			};
			$set_sender = function ($mailer) {
				if (empty($mailer->Sender)) {
					$mailer->Sender = $mailer->From;
				}
			};
			add_filter('wp_mail_from', $set_from, 99);
			add_action('phpmailer_init', $set_sender, 99);
			@wp_mail($to, $title, $text);
			remove_filter('wp_mail_from', $set_from, 99);
			remove_action('phpmailer_init', $set_sender, 99);
		}
		if (defined('DCSK_DISCORD_WEBHOOK') && DCSK_DISCORD_WEBHOOK) {
			$content = $title . "\n" . $text;
			if (function_exists('mb_substr')) {
				$content = mb_substr($content, 0, 1900);
			} else {
				$content = substr($content, 0, 1900);
			}
			wp_remote_post(DCSK_DISCORD_WEBHOOK, array(
				'timeout'  => 5,
				'blocking' => false,
				'headers'  => array('Content-Type' => 'application/json'),
				'body'     => wp_json_encode(array('content' => $content)),
			));
		}
	}

	/* =========================================================
	 * Événements
	 * ======================================================= */

	public static function on_upgrade_start($return) {
		self::$upgrading = true;
		return $return;
	}

	public static function on_plugin_activated($plugin) {
		self::snapshot_active_plugins();
		if (self::$upgrading) {
			return;
		}
		self::alert('warning', 'plugin activé : ' . $plugin, "Le plugin $plugin vient d'être activé.\n\n" . self::context());
	}

	public static function on_plugin_deactivated($plugin) {
		self::snapshot_active_plugins();
		if (self::$upgrading) {
			return;
		}
		self::alert('warning', 'plugin désactivé : ' . $plugin, "Le plugin $plugin vient d'être désactivé.\n\n" . self::context());
	}

	public static function on_plugin_deleted($plugin, $deleted) {
		if (!$deleted) {
			return;
		}
		$dir = dirname($plugin);
		self::add_accept($dir === '.' ? 'plugins/' . $plugin : 'plugins/' . $dir . '/');
		self::alert('warning', 'plugin supprimé : ' . $plugin, "Le plugin $plugin a été supprimé depuis l'administration.\n\n" . self::context());
	}

	public static function on_theme_deleted($stylesheet, $deleted) {
		if (!$deleted) {
			return;
		}
		self::add_accept('themes/' . $stylesheet . '/');
		self::alert('warning', 'thème supprimé : ' . $stylesheet, "Le thème $stylesheet a été supprimé depuis l'administration.\n\n" . self::context());
	}

	public static function on_switch_theme($name) {
		self::alert('warning', 'thème changé : ' . $name, "Le thème actif est maintenant : $name.\n\n" . self::context());
	}

	/**
	 * Mise à jour ou installation par le processus normal de WordPress :
	 * les fichiers concernés sont acceptés automatiquement au prochain scan.
	 */
	public static function on_upgrade_complete($upgrader, $extra) {
		$type   = isset($extra['type']) ? $extra['type'] : '';
		$action = isset($extra['action']) ? $extra['action'] : '';
		$dest   = (is_object($upgrader) && isset($upgrader->result['destination_name'])) ? $upgrader->result['destination_name'] : '';
		$items  = array();

		if ($type === 'plugin') {
			$list = isset($extra['plugins']) ? (array) $extra['plugins'] : (isset($extra['plugin']) ? array($extra['plugin']) : array());
			foreach ($list as $p) {
				$d = dirname($p);
				self::add_accept($d === '.' ? 'plugins/' . $p : 'plugins/' . $d . '/');
				$items[] = $p;
			}
			if ($dest) {
				self::add_accept('plugins/' . $dest . '/');
				$items[] = $dest;
			}
		} elseif ($type === 'theme') {
			$list = isset($extra['themes']) ? (array) $extra['themes'] : (isset($extra['theme']) ? array($extra['theme']) : array());
			foreach ($list as $t) {
				self::add_accept('themes/' . $t . '/');
				$items[] = $t;
			}
			if ($dest) {
				self::add_accept('themes/' . $dest . '/');
				$items[] = $dest;
			}
		} elseif ($type === 'core') {
			self::add_accept('core/wp-admin/');
			self::add_accept('core/wp-includes/');
			self::add_accept('@core-root');
			$items[] = 'WordPress';
		} elseif ($type === 'translation') {
			self::add_accept('languages/');
			$items[] = 'traductions';
		}

		$items = array_unique($items);
		$label = ($action === 'install' ? 'installation' : 'mise à jour') . ' ' . $type . ' : ' . implode(', ', $items);
		if ($action === 'install' && in_array($type, array('plugin', 'theme'), true)) {
			self::alert('warning', $label, "Nouvel élément installé : " . implode(', ', $items) . "\n\n" . self::context());
		} else {
			self::log('info', $label . ' (' . self::who() . ')');
		}
		self::$upgrading = false;
	}

	/** Un changement de rôle vers administrateur est-il légitime ? */
	private static function admin_change_allowed() {
		if (defined('WP_CLI') && WP_CLI) {
			return true;
		}
		if (defined('WP_INSTALLING') && WP_INSTALLING) {
			return true;
		}
		return function_exists('current_user_can') && is_user_logged_in() && current_user_can('promote_users');
	}

	private static function block_admins() {
		return self::flag('DCSK_BLOCK_ADMIN_CREATION', true);
	}

	/** Filtre bas niveau : empêche l'écriture du rôle administrateur hors contexte autorisé. */
	public static function guard_capabilities_meta($check, $user_id, $meta_key, $meta_value) {
		global $wpdb;
		if ($meta_key !== $wpdb->get_blog_prefix() . 'capabilities') {
			return $check;
		}
		if (!is_array($meta_value) || empty($meta_value['administrator'])) {
			return $check;
		}
		if (self::admin_change_allowed()) {
			return $check;
		}
		$current = get_user_meta($user_id, $meta_key, true);
		if (is_array($current) && !empty($current['administrator'])) {
			return $check;
		}
		if (!self::block_admins()) {
			return $check;
		}
		self::alert('critical', 'création d\'administrateur BLOQUÉE', "Une tentative d'attribuer le rôle administrateur à l'utilisateur #$user_id a été bloquée.\n\n" . self::context(), 'blockadmin' . $user_id);
		return false;
	}

	public static function on_set_user_role($user_id, $role, $old_roles) {
		if ($role !== 'administrator' || in_array('administrator', (array) $old_roles, true)) {
			return;
		}
		$u = get_userdata($user_id);
		$name = $u ? $u->user_login . ' (' . $u->user_email . ')' : '#' . $user_id;
		if (self::admin_change_allowed()) {
			self::snapshot_admins();
			self::alert('warning', 'nouvel administrateur : ' . $name, "Le compte $name est maintenant administrateur.\n\n" . self::context());
			return;
		}
		if (self::block_admins() && $u) {
			$u->set_role('subscriber');
			self::alert('critical', 'administrateur BLOQUÉ : ' . $name, "Le compte $name a reçu le rôle administrateur hors contexte autorisé. Il a été rétrogradé en abonné.\n\n" . self::context(), 'blockadmin' . $user_id);
		} else {
			self::alert('critical', 'nouvel administrateur suspect : ' . $name, "Le compte $name a reçu le rôle administrateur hors contexte autorisé.\n\n" . self::context());
		}
	}

	public static function on_add_user_role($user_id, $role) {
		if ($role !== 'administrator') {
			return;
		}
		$u = get_userdata($user_id);
		if (!$u) {
			return;
		}
		if (self::admin_change_allowed()) {
			self::snapshot_admins();
			return;
		}
		if (self::block_admins()) {
			$u->remove_role('administrator');
			self::alert('critical', 'administrateur BLOQUÉ : ' . $u->user_login, "Ajout du rôle administrateur à {$u->user_login} bloqué.\n\n" . self::context(), 'blockadmin' . $user_id);
		}
	}

	public static function on_profile_update($user_id, $old) {
		$u = get_userdata($user_id);
		if (!$u || !in_array('administrator', (array) $u->roles, true) || !is_object($old)) {
			return;
		}
		if ($old->user_email !== $u->user_email) {
			self::alert('warning', 'email administrateur modifié : ' . $u->user_login, "Ancien : {$old->user_email}\nNouveau : {$u->user_email}\n\n" . self::context());
		}
	}

	public static function on_login($login, $user) {
		if (!is_object($user) || !user_can($user, 'manage_options')) {
			return;
		}
		$group = self::ip_group(self::ip());
		$known = get_user_meta($user->ID, 'dcsk_ips', true);
		$known = is_array($known) ? $known : array();
		if (!in_array($group, $known, true)) {
			if ($known) {
				self::alert('warning', 'connexion admin depuis une nouvelle IP : ' . $login, "Le compte administrateur $login s'est connecté depuis une adresse jamais vue.\n\n" . self::context());
			}
			array_unshift($known, $group);
			update_user_meta($user->ID, 'dcsk_ips', array_slice($known, 0, 15));
		}
	}

	public static function on_option_updated($option, $old, $new) {
		$watched = array('siteurl', 'home', 'admin_email', 'users_can_register', 'default_role');
		if (!in_array($option, $watched, true)) {
			return;
		}
		$fmt = function ($v) {
			return is_scalar($v) ? (string) $v : wp_json_encode($v);
		};
		self::alert('warning', 'réglage sensible modifié : ' . $option, "Option : $option\nAvant : " . $fmt($old) . "\nAprès : " . $fmt($new) . "\n\n" . self::context());
	}

	public static function on_app_password($user_id, $item) {
		$u = get_userdata($user_id);
		$name = $u ? $u->user_login : '#' . $user_id;
		$label = is_array($item) && isset($item['name']) ? $item['name'] : '';
		self::alert('critical', 'mot de passe d\'application créé : ' . $name, "Un mot de passe d'application ($label) a été créé pour $name. Il permet l'accès à l'API sans 2FA.\n\n" . self::context());
	}

	/* =========================================================
	 * Instantanés lus directement en base (insensibles aux filtres)
	 * ======================================================= */

	public static function current_admins() {
		global $wpdb;
		$key  = $wpdb->get_blog_prefix() . 'capabilities';
		$rows = $wpdb->get_results($wpdb->prepare(
			"SELECT u.ID, u.user_login, u.user_email FROM {$wpdb->users} u INNER JOIN {$wpdb->usermeta} m ON m.user_id = u.ID WHERE m.meta_key = %s AND m.meta_value LIKE %s",
			$key,
			'%' . $wpdb->esc_like('"administrator"') . '%'
		));
		$out = array();
		foreach ((array) $rows as $r) {
			$out[(int) $r->ID] = $r->user_login . ' (' . $r->user_email . ')';
		}
		ksort($out);
		return $out;
	}

	public static function current_active_plugins() {
		global $wpdb;
		$raw = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", 'active_plugins'));
		$list = maybe_unserialize($raw);
		$list = is_array($list) ? array_values($list) : array();
		sort($list);
		return $list;
	}

	private static function raw_option($name) {
		global $wpdb;
		return $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $name));
	}

	private static function snapshot_admins() {
		$state = self::get(self::OPT_STATE);
		$state['admins'] = self::current_admins();
		self::put(self::OPT_STATE, $state);
	}

	private static function snapshot_active_plugins() {
		$state = self::get(self::OPT_STATE);
		$state['active_plugins'] = self::current_active_plugins();
		self::put(self::OPT_STATE, $state);
	}

	/* =========================================================
	 * Empreinte des fichiers
	 * ======================================================= */

	/** Dossiers surveillés : clé logique => [chemin, récursif]. */
	private static function roots() {
		$roots = array(
			'core'       => array(ABSPATH, false),
			'core/wp-admin'    => array(ABSPATH . 'wp-admin', true),
			'core/wp-includes' => array(ABSPATH . WPINC, true),
			'content'    => array(WP_CONTENT_DIR, false),
			'plugins'    => array(WP_PLUGIN_DIR, true),
			'mu-plugins' => array(WPMU_PLUGIN_DIR, true),
			'themes'     => array(get_theme_root(), true),
		);
		if (defined('WP_LANG_DIR') && is_dir(WP_LANG_DIR)) {
			$roots['languages'] = array(WP_LANG_DIR, true);
		}
		return $roots;
	}

	/** Un chemin de la référence relève-t-il d'une règle d'exclusion ? */
	private static function path_skipped($path) {
		$parts = explode('/', $path);
		if (self::skip_file((string) end($parts))) {
			return true;
		}
		return (bool) array_intersect(array_slice($parts, 1, -1), self::SKIP_DIRS);
	}

	private static function skip_file($name) {
		// Journaux et données non exécutables écrits en continu par certains plugins (WPML, etc.).
		return (bool) preg_match('/\.(log|ndjson)$/i', $name) || in_array($name, self::SKIP_FILES, true);
	}

	/** Empreinte d'un fichier : taille, ctime (non falsifiable par touch) et mtime. */
	private static function fp($size, $ctime, $mtime) {
		return $size . ':' . $ctime . ':' . $mtime;
	}

	public static function fingerprint() {
		$map = array();
		foreach (self::roots() as $key => $def) {
			list($path, $recursive) = $def;
			$path = rtrim($path, '/\\');
			if (!is_dir($path)) {
				continue;
			}
			if (!$recursive) {
				foreach ((array) @scandir($path) as $f) {
					$full = $path . '/' . $f;
					if ($f === '.' || $f === '..' || !is_file($full) || self::skip_file($f)) {
						continue;
					}
					$map[$key . '/' . $f] = self::fp(@filesize($full), @filectime($full), @filemtime($full));
				}
				continue;
			}
			try {
				$dir = new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS);
				$filter = new RecursiveCallbackFilterIterator($dir, function ($current) {
					if ($current->isDir()) {
						return !in_array($current->getFilename(), self::SKIP_DIRS, true) && !$current->isLink();
					}
					return !self::skip_file($current->getFilename());
				});
				$it = new RecursiveIteratorIterator($filter, RecursiveIteratorIterator::LEAVES_ONLY);
				$plen = strlen($path) + 1;
				foreach ($it as $file) {
					if (!$file->isFile()) {
						continue;
					}
					$rel = str_replace('\\', '/', substr($file->getPathname(), $plen));
					$map[$key . '/' . $rel] = self::fp($file->getSize(), $file->getCTime(), $file->getMTime());
				}
			} catch (Exception $e) {
				self::log('warning', 'Lecture impossible : ' . $key . ' (' . $e->getMessage() . ')');
			}
		}

		// wp-config.php placé au-dessus de la racine.
		$parent = dirname(ABSPATH) . '/wp-config.php';
		if (!file_exists(ABSPATH . 'wp-config.php') && @is_file($parent)) {
			$map['core/../wp-config.php'] = self::fp(@filesize($parent), @filectime($parent), @filemtime($parent));
		}
		ksort($map);
		return $map;
	}

	/** Fichiers exécutables présents dans uploads. */
	public static function uploads_exec() {
		$base = function_exists('wp_get_upload_dir') ? wp_get_upload_dir() : wp_upload_dir(null, false);
		$path = isset($base['basedir']) ? rtrim($base['basedir'], '/\\') : '';
		$out  = array();
		if (!$path || !is_dir($path)) {
			return $out;
		}
		try {
			$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::LEAVES_ONLY);
			$plen = strlen($path) + 1;
			foreach ($it as $file) {
				if (!$file->isFile()) {
					continue;
				}
				$name = strtolower($file->getFilename());
				$ext  = pathinfo($name, PATHINFO_EXTENSION);
				$hit  = in_array($ext, self::EXEC_EXT, true) || preg_match('/\.(php\d?|phtml|phar)\./', $name);
				if (!$hit) {
					continue;
				}
				$rel = str_replace('\\', '/', substr($file->getPathname(), $plen));
				if (strpos($rel, 'cache/wpml/') === 0) {
					continue;
				}
				$out['uploads/' . $rel] = self::fp($file->getSize(), $file->getCTime(), $file->getMTime());
			}
		} catch (Exception $e) {
			self::log('warning', 'Lecture impossible : uploads (' . $e->getMessage() . ')');
		}
		ksort($out);
		return $out;
	}

	/** Ajoute le blocage de PHP dans uploads (Apache / LiteSpeed). */
	public static function ensure_uploads_htaccess() {
		$soft = isset($_SERVER['SERVER_SOFTWARE']) ? strtolower((string) $_SERVER['SERVER_SOFTWARE']) : '';
		$apache = strpos($soft, 'apache') !== false || strpos($soft, 'litespeed') !== false || file_exists(ABSPATH . '.htaccess');
		if (!$apache) {
			return;
		}
		$base = function_exists('wp_get_upload_dir') ? wp_get_upload_dir() : wp_upload_dir(null, false);
		if (empty($base['basedir']) || !is_dir($base['basedir'])) {
			return;
		}
		$file = rtrim($base['basedir'], '/\\') . '/.htaccess';
		$current = file_exists($file) ? (string) @file_get_contents($file) : '';
		if (strpos($current, 'DC-NO-PHP') !== false) {
			return;
		}
		$rule = "\n# DC-NO-PHP\n<FilesMatch \"\\.(php[0-9]?|phtml|pht|phps|phar)$\">\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n</FilesMatch>\n";
		if (@file_put_contents($file, $current . $rule, LOCK_EX) !== false) {
			self::log('info', 'Blocage de PHP ajouté dans uploads/.htaccess');
			self::add_accept('uploads-htaccess');
		}
	}

	private static function pack_map($map) {
		$raw = serialize($map);
		return function_exists('gzdeflate') ? 'z:' . base64_encode(gzdeflate($raw, 6)) : 'r:' . base64_encode($raw);
	}

	private static function unpack_map($data) {
		if (!is_string($data) || $data === '') {
			return null;
		}
		$mode = substr($data, 0, 2);
		$body = base64_decode(substr($data, 2));
		$raw  = $mode === 'z:' && function_exists('gzinflate') ? @gzinflate($body) : $body;
		$map = $raw !== false ? @unserialize($raw, array('allowed_classes' => false)) : false;
		return is_array($map) ? $map : null;
	}

	/* =========================================================
	 * Acceptation automatique (processus normal de mise à jour)
	 * ======================================================= */

	public static function add_accept($prefix) {
		$list = self::get(self::OPT_ACCEPT);
		$list[$prefix] = time() + DAY_IN_SECONDS;
		self::put(self::OPT_ACCEPT, $list);
	}

	private static function is_accepted($path, $accept) {
		foreach ($accept as $prefix => $until) {
			if ($until < time()) {
				continue;
			}
			if ($prefix === '@core-root') {
				if (preg_match('#^core/(index|wp-activate|wp-blog-header|wp-comments-post|wp-config-sample|wp-cron|wp-links-opml|wp-load|wp-login|wp-mail|wp-settings|wp-signup|wp-trackback|xmlrpc)\.php$#', $path) || in_array($path, array('core/license.txt', 'core/readme.html'), true)) {
					return true;
				}
				continue;
			}
			if ($prefix === 'uploads-htaccess') {
				continue;
			}
			if (strpos($path, $prefix) === 0) {
				return true;
			}
		}
		return false;
	}

	/* =========================================================
	 * Comparaison
	 * ======================================================= */

	/**
	 * Compare deux empreintes. Les changements acceptés sont intégrés à la référence,
	 * les autres sont renvoyés comme anomalies.
	 */
	public static function diff_maps($baseline, $current, $accept) {
		$pending = array();
		$new_baseline = $baseline;
		foreach ($current as $path => $fp) {
			if (!isset($baseline[$path])) {
				if (self::is_accepted($path, $accept)) {
					$new_baseline[$path] = $fp;
				} else {
					$pending[$path] = 'ajouté';
				}
			} elseif ($baseline[$path] !== $fp) {
				if (self::is_accepted($path, $accept)) {
					$new_baseline[$path] = $fp;
				} else {
					$pending[$path] = 'modifié';
				}
			}
		}
		foreach ($baseline as $path => $fp) {
			if (!isset($current[$path])) {
				if (self::is_accepted($path, $accept)) {
					unset($new_baseline[$path]);
				} else {
					$pending[$path] = 'supprimé';
				}
			}
		}
		ksort($pending);
		return array($pending, $new_baseline);
	}

	private static function component($path) {
		$parts = explode('/', $path);
		if (in_array($parts[0], array('plugins', 'themes'), true) && isset($parts[1]) && count($parts) > 2) {
			return $parts[0] . '/' . $parts[1];
		}
		if ($parts[0] === 'core' && isset($parts[1]) && in_array($parts[1], array('wp-admin', 'wp-includes'), true)) {
			return 'core/' . $parts[1];
		}
		return $parts[0];
	}

	/* =========================================================
	 * Scan
	 * ======================================================= */

	public static function run_scan($force_notify = false) {
		if (get_transient('dcsk_lock')) {
			return null;
		}
		set_transient('dcsk_lock', 1, 10 * MINUTE_IN_SECONDS);
		if (function_exists('set_time_limit')) {
			@set_time_limit(300);
		}
		$started = microtime(true);

		self::ensure_uploads_htaccess();

		$state = self::get(self::OPT_STATE);
		if (isset($state['kit_version']) && $state['kit_version'] !== DCSK_VERSION) {
			self::add_accept('mu-plugins/' . basename(__FILE__));
			self::log('info', 'DC Security Kit mis à jour : ' . $state['kit_version'] . ' vers ' . DCSK_VERSION);
		}
		$state['kit_version'] = DCSK_VERSION;
		$accept  = self::get(self::OPT_ACCEPT);
		$files   = self::fingerprint();
		$uploads = self::uploads_exec();
		$admins  = self::current_admins();
		$active  = self::current_active_plugins();
		$base    = self::unpack_map(get_option(self::OPT_BASELINE));

		// Premier passage : enregistrement de la référence.
		if ($base === null) {
			self::put(self::OPT_BASELINE, self::pack_map(array('files' => $files, 'uploads' => $uploads)));
			$state['admins'] = $admins;
			$state['active_plugins'] = $active;
			$state['pending'] = array();
			$state['last_scan'] = time();
			$state['files_count'] = count($files);
			$state['installed'] = time();
			self::put(self::OPT_STATE, $state);
			self::put(self::OPT_ACCEPT, array());
			delete_transient('dcsk_lock');
			self::log('info', 'Référence initiale enregistrée (' . count($files) . ' fichiers).');
			self::send(
				'[DC Security] Activé sur ' . wp_parse_url(home_url(), PHP_URL_HOST),
				"DC Security Kit " . DCSK_VERSION . " est actif.\n\nRéférence : " . count($files) . " fichiers, " . count($admins) . " administrateur(s) :\n- " . implode("\n- ", $admins) . "\n\nSite : " . home_url()
			);
			return array('initial' => true, 'files' => count($files));
		}

		$base_files   = isset($base['files']) ? $base['files'] : array();
		// Fichiers devenus exclus (nouvelle règle) : retirés de la référence sans alerte.
		foreach (array_keys($base_files) as $path) {
			if (self::path_skipped($path)) {
				unset($base_files[$path]);
			}
		}
		$base_uploads = isset($base['uploads']) ? $base['uploads'] : array();
		list($pending_files, $new_files)     = self::diff_maps($base_files, $files, $accept);
		list($pending_uploads, $new_uploads) = self::diff_maps($base_uploads, $uploads, array());

		// Seuls les ajouts et modifications de PHP dans uploads sont des anomalies.
		foreach ($pending_uploads as $p => $what) {
			if ($what === 'supprimé') {
				unset($pending_uploads[$p], $new_uploads[$p]);
			}
		}

		self::put(self::OPT_BASELINE, self::pack_map(array('files' => $new_files, 'uploads' => $new_uploads)));

		// Une acceptation automatique ne sert qu'une fois : au scan qui suit la mise à jour.
		self::put(self::OPT_ACCEPT, array());

		$issues = array();

		// Administrateurs ajoutés hors processus (écriture directe en base, etc.).
		$known = isset($state['admins']) && is_array($state['admins']) ? $state['admins'] : array();
		foreach ($admins as $id => $label) {
			if (!isset($known[$id])) {
				$issues['admin:' . $id] = 'Nouvel administrateur non validé : #' . $id . ' ' . $label;
			}
		}

		$state['admins'] = array_intersect_key($known, $admins);

		// Plugins activés hors processus.
		$known_active = isset($state['active_plugins']) && is_array($state['active_plugins']) ? $state['active_plugins'] : array();
		foreach (array_diff($active, $known_active) as $p) {
			$issues['active:' . $p] = 'Plugin activé hors administration : ' . $p;
		}
		$state['active_plugins'] = array_values(array_intersect($known_active, $active));

		// Réglages dangereux (lus en base).
		if ((string) self::raw_option('users_can_register') === '1' && !self::flag('DCSK_ALLOW_REGISTRATION', false)) {
			$issues['opt:register'] = "Inscriptions WordPress ouvertes (users_can_register = 1, neutralisé par le kit)";
		}
		$role = (string) self::raw_option('default_role');
		if (in_array($role, array('administrator', 'editor', 'author', 'shop_manager'), true)) {
			$issues['opt:role'] = "Rôle par défaut dangereux en base : $role (neutralisé par le kit)";
		}

		// Versions vulnérables connues.
		foreach (self::vulnerable_versions() as $k => $msg) {
			$issues['vuln:' . $k] = $msg;
		}

		foreach ($pending_uploads as $p => $what) {
			$issues['up:' . $p] = 'Fichier exécutable dans uploads (' . $what . ') : ' . $p;
		}

		// Regroupement des fichiers modifiés par composant.
		$groups = array();
		foreach ($pending_files as $p => $what) {
			$groups[self::component($p)][] = $what . ' : ' . $p;
		}

		$state['pending'] = array('files' => $pending_files, 'issues' => $issues);
		$state['last_scan'] = time();
		$state['files_count'] = count($new_files);
		$state['scan_time'] = round(microtime(true) - $started, 2);

		$has = !empty($pending_files) || !empty($issues);
		$sig = $has ? md5(wp_json_encode($state['pending'])) : '';
		$old_sig = isset($state['sig']) ? $state['sig'] : '';
		$last_alert = isset($state['alerted_at']) ? (int) $state['alerted_at'] : 0;

		if ($has && ($sig !== $old_sig || time() - $last_alert > DAY_IN_SECONDS || $force_notify)) {
			$body = '';
			if ($issues) {
				$body .= "POINTS CRITIQUES\n- " . implode("\n- ", $issues) . "\n\n";
			}
			if ($groups) {
				$body .= "FICHIERS MODIFIÉS HORS MISE À JOUR NORMALE (" . count($pending_files) . ")\n";
				$shown = 0;
				foreach ($groups as $comp => $lines) {
					$body .= "\n[$comp] " . count($lines) . " fichier(s)\n";
					foreach (array_slice($lines, 0, 15) as $l) {
						$body .= "  " . $l . "\n";
						$shown++;
					}
					if (count($lines) > 15) {
						$body .= "  ... et " . (count($lines) - 15) . " autre(s)\n";
					}
					if ($shown > 80) {
						$body .= "\n(liste tronquée)\n";
						break;
					}
				}
				$body .= "\n";
			}
			$body .= "Si ces changements sont légitimes (mise à jour par FTP, modification manuelle) :\n- Outils > DC Security > Valider l'état actuel\n- ou en SSH : wp dcsk accept\n\nTant qu'ils ne sont pas validés, un rappel est envoyé chaque jour.";
			$count = count($pending_files) + count($issues);
			self::alert('critical', $count . ' anomalie(s) détectée(s)', $body);
			$state['sig'] = $sig;
			$state['alerted_at'] = time();
		} elseif (!$has) {
			$state['sig'] = '';
		}

		self::put(self::OPT_STATE, $state);
		delete_transient('dcsk_lock');
		return array('files' => count($pending_files), 'issues' => count($issues));
	}

	/** Valide l'état actuel comme nouvelle référence. */
	public static function accept_all($by = null) {
		$files   = self::fingerprint();
		$uploads = self::uploads_exec();
		self::put(self::OPT_BASELINE, self::pack_map(array('files' => $files, 'uploads' => $uploads)));
		$state = self::get(self::OPT_STATE);
		$state['admins'] = self::current_admins();
		$state['active_plugins'] = self::current_active_plugins();
		$state['pending'] = array();
		$state['sig'] = '';
		$state['last_scan'] = time();
		$state['files_count'] = count($files);
		self::put(self::OPT_STATE, $state);
		self::put(self::OPT_ACCEPT, array());
		self::log('info', 'État actuel validé comme référence par ' . ($by ? $by : self::who()) . ' (' . count($files) . ' fichiers).');
		return count($files);
	}

	public static function vulnerable_versions() {
		$out = array();
		$avada = wp_get_theme('Avada');
		if ($avada->exists() && version_compare($avada->get('Version'), self::MIN_VERSIONS['theme:Avada'], '<')) {
			$out['Avada'] = 'Avada ' . $avada->get('Version') . ' vulnérable : mettre à jour (minimum ' . self::MIN_VERSIONS['theme:Avada'] . ')';
		}
		$fb = WP_PLUGIN_DIR . '/fusion-builder/fusion-builder.php';
		if (is_file($fb)) {
			$data = get_file_data($fb, array('Version' => 'Version'));
			if (!empty($data['Version']) && version_compare($data['Version'], self::MIN_VERSIONS['plugin:fusion-builder'], '<')) {
				$out['fusion-builder'] = 'Fusion Builder ' . $data['Version'] . ' vulnérable : mettre à jour (minimum ' . self::MIN_VERSIONS['plugin:fusion-builder'] . ')';
			}
		}
		return $out;
	}

	/* =========================================================
	 * Mise à jour automatique signée
	 * ======================================================= */

	/**
	 * Vérifie une version publiée. Renvoie true, ou la raison du refus.
	 * Message signé : "DCSK\n{version}\n{sha256 du fichier}" (Ed25519).
	 */
	public static function verify_release($meta, $code, $current, $public_key_b64) {
		if (!is_array($meta) || empty($meta['version']) || empty($meta['sha256']) || empty($meta['signature'])) {
			return 'manifeste incomplet';
		}
		if (!preg_match('/^\d+\.\d+\.\d+$/', $meta['version'])) {
			return 'numéro de version invalide';
		}
		if (!version_compare($meta['version'], $current, '>')) {
			return 'version non supérieure à la version installée';
		}
		if (!is_string($code) || !hash_equals((string) $meta['sha256'], hash('sha256', $code))) {
			return 'empreinte du fichier différente du manifeste';
		}
		if (strpos($code, '<?php') !== 0 || strpos($code, "define('DCSK_VERSION', '" . $meta['version'] . "');") === false) {
			return 'contenu inattendu';
		}
		if (!function_exists('sodium_crypto_sign_verify_detached')) {
			return 'vérification de signature indisponible (sodium)';
		}
		$sig = base64_decode((string) $meta['signature'], true);
		$pk  = base64_decode((string) $public_key_b64, true);
		if ($sig === false || $pk === false || strlen($sig) !== 64 || strlen($pk) !== 32) {
			return 'signature ou clé publique mal formée';
		}
		$message = "DCSK\n" . $meta['version'] . "\n" . $meta['sha256'];
		try {
			$ok = sodium_crypto_sign_verify_detached($sig, $message, $pk);
		} catch (Exception $e) {
			$ok = false;
		}
		return $ok ? true : 'signature invalide';
	}

	public static function check_update($force = false) {
		$result = self::do_update($force === true);
		$state  = self::get(self::OPT_STATE);
		$state['update_check']  = time();
		$state['update_result'] = $result;
		self::put(self::OPT_STATE, $state);
		return $result;
	}

	private static function do_update($force) {
		if (!$force && !self::flag('DCSK_AUTO_UPDATE', true)) {
			return 'mise à jour automatique désactivée';
		}
		if (strpos(self::PUBLIC_KEY, 'REMPLACER') === 0) {
			return 'clé publique non configurée';
		}
		$base = defined('DCSK_UPDATE_BASE') ? DCSK_UPDATE_BASE : self::UPDATE_BASE;
		if (strpos($base, 'GITHUB_USER') !== false) {
			return 'adresse de publication non configurée';
		}
		$args = array('timeout' => 20, 'redirection' => 5);
		$r = wp_remote_get($base . 'latest.json', $args);
		if (is_wp_error($r) || (int) wp_remote_retrieve_response_code($r) !== 200) {
			return 'manifeste inaccessible';
		}
		$meta = json_decode(wp_remote_retrieve_body($r), true);
		if (!is_array($meta) || empty($meta['version'])) {
			return 'manifeste invalide';
		}
		if (!version_compare($meta['version'], DCSK_VERSION, '>')) {
			return 'à jour (' . DCSK_VERSION . ')';
		}
		$r = wp_remote_get($base . 'dc-security-kit.php', $args);
		if (is_wp_error($r) || (int) wp_remote_retrieve_response_code($r) !== 200) {
			return 'fichier de la version ' . $meta['version'] . ' inaccessible';
		}
		$code  = wp_remote_retrieve_body($r);
		$check = self::verify_release($meta, $code, DCSK_VERSION, self::PUBLIC_KEY);
		if ($check !== true) {
			self::alert('critical', 'mise à jour du kit REFUSÉE', "Une version " . $meta['version'] . " a été proposée mais refusée.\nRaison : $check\n\nSi tu n'as pas publié cette version, l'adresse de publication est peut-être compromise.", 'dcskupd' . $meta['version']);
			return 'refusée : ' . $check;
		}
		$target = __FILE__;
		$tmp    = $target . '.new';
		if (@file_put_contents($tmp, $code, LOCK_EX) !== strlen($code) || !@rename($tmp, $target)) {
			@unlink($tmp);
			self::alert('warning', 'mise à jour du kit impossible', "Écriture impossible dans " . dirname($target) . ". Vérifier les droits du dossier mu-plugins.", 'dcskwrite');
			return 'écriture impossible';
		}
		if (function_exists('opcache_invalidate')) {
			@opcache_invalidate($target, true);
		}
		self::log('info', 'Kit mis à jour automatiquement : ' . DCSK_VERSION . ' vers ' . $meta['version'] . ' (signature vérifiée)');
		return 'mis à jour vers ' . $meta['version'];
	}

	/* =========================================================
	 * Rapport hebdomadaire (signal de vie)
	 * ======================================================= */

	public static function weekly_report() {
		$state   = self::get(self::OPT_STATE);
		$pending = isset($state['pending']) ? $state['pending'] : array();
		$nb      = (isset($pending['files']) ? count($pending['files']) : 0) + (isset($pending['issues']) ? count($pending['issues']) : 0);

		$updates = array();
		$up = get_site_transient('update_plugins');
		if (is_object($up) && !empty($up->response)) {
			foreach ($up->response as $file => $info) {
				$updates[] = 'plugin ' . dirname($file) . ' -> ' . (isset($info->new_version) ? $info->new_version : '?');
			}
		}
		$ut = get_site_transient('update_themes');
		if (is_object($ut) && !empty($ut->response)) {
			foreach ($ut->response as $slug => $info) {
				$updates[] = 'thème ' . $slug . ' -> ' . (isset($info['new_version']) ? $info['new_version'] : '?');
			}
		}
		$uc = get_site_transient('update_core');
		if (is_object($uc) && !empty($uc->updates[0]) && isset($uc->updates[0]->response) && $uc->updates[0]->response === 'upgrade') {
			$updates[] = 'WordPress -> ' . $uc->updates[0]->current;
		}

		$events = array();
		foreach (self::get(self::OPT_LOG) as $e) {
			if ($e['t'] < time() - WEEK_IN_SECONDS) {
				break;
			}
			$events[] = wp_date('d/m H:i', $e['t']) . ' [' . $e['l'] . '] ' . $e['m'];
		}

		$body  = 'Statut : ' . ($nb ? "$nb anomalie(s) en attente de validation" : 'aucune anomalie') . "\n";
		$body .= 'Dernier scan : ' . (isset($state['last_scan']) ? wp_date('d/m/Y H:i', $state['last_scan']) : 'jamais') . "\n";
		$body .= 'Fichiers surveillés : ' . (isset($state['files_count']) ? $state['files_count'] : 0) . "\n";
		$body .= 'Version du kit : ' . DCSK_VERSION . (isset($state['update_result']) ? ' (dernière vérification : ' . $state['update_result'] . ')' : '') . "\n\n";
		$body .= "Administrateurs :\n- " . implode("\n- ", self::current_admins()) . "\n\n";
		$body .= 'Mises à jour disponibles : ' . ($updates ? "\n- " . implode("\n- ", $updates) : 'aucune') . "\n\n";
		$body .= 'Événements des 7 derniers jours : ' . ($events ? "\n" . implode("\n", array_slice($events, 0, 60)) : 'aucun') . "\n\nSite : " . home_url();

		$host = wp_parse_url(home_url(), PHP_URL_HOST);
		self::send('[DC Security] Rapport hebdo ' . $host . ' : ' . ($nb ? "$nb anomalie(s)" : 'OK'), $body);

		// Le scan horaire ne tourne pas ? Le signaler.
		if (empty($state['last_scan']) || time() - (int) $state['last_scan'] > 6 * HOUR_IN_SECONDS) {
			self::send('[DC Security] Attention ' . $host . ' : scans en retard', "Le dernier scan date de plus de 6 heures. Vérifier WP-Cron (DISABLE_WP_CRON, trafic faible) et ajouter une tâche planifiée qui appelle " . site_url('wp-cron.php') . " toutes les 15 minutes.");
		}
	}

	/* =========================================================
	 * Administration
	 * ======================================================= */

	public static function admin_menu() {
		add_management_page('DC Security', 'DC Security', 'manage_options', 'dc-security', array(__CLASS__, 'admin_page'));
	}

	public static function admin_notice() {
		if (!current_user_can('manage_options')) {
			return;
		}
		$state = self::get(self::OPT_STATE);
		$p = isset($state['pending']) ? $state['pending'] : array();
		$nb = (isset($p['files']) ? count($p['files']) : 0) + (isset($p['issues']) ? count($p['issues']) : 0);
		if (!$nb) {
			return;
		}
		$url = admin_url('tools.php?page=dc-security');
		echo '<div class="notice notice-error"><p><strong>DC Security :</strong> ' . (int) $nb . ' anomalie(s) de sécurité en attente. <a href="' . esc_url($url) . '">Voir le détail</a></p></div>';
	}

	public static function admin_action() {
		if (!current_user_can('manage_options')) {
			wp_die('Accès refusé.');
		}
		check_admin_referer('dcsk_action');
		$do  = isset($_POST['do']) ? sanitize_key($_POST['do']) : '';
		$msg = '';
		if ($do === 'scan') {
			delete_transient('dcsk_lock');
			self::run_scan(true);
			$msg = 'scan';
		} elseif ($do === 'accept') {
			self::accept_all(wp_get_current_user()->user_login . ' (administration)');
			$msg = 'accept';
		} elseif ($do === 'test') {
			self::send('[DC Security] Test ' . wp_parse_url(home_url(), PHP_URL_HOST), "Test d'alerte envoyé depuis l'administration.\n\n" . self::context());
			$msg = 'test';
		}
		wp_safe_redirect(admin_url('tools.php?page=dc-security&dcsk=' . $msg));
		exit;
	}

	public static function admin_page() {
		if (!current_user_can('manage_options')) {
			return;
		}
		$state = self::get(self::OPT_STATE);
		$p = isset($state['pending']) ? $state['pending'] : array();
		$files = isset($p['files']) ? $p['files'] : array();
		$issues = isset($p['issues']) ? $p['issues'] : array();
		$done = isset($_GET['dcsk']) ? sanitize_key($_GET['dcsk']) : '';
		$labels = array('scan' => 'Scan effectué.', 'accept' => 'État actuel validé comme référence.', 'test' => 'Message de test envoyé.');

		echo '<div class="wrap"><h1>DC Security Kit ' . esc_html(DCSK_VERSION) . '</h1>';
		if (isset($labels[$done])) {
			echo '<div class="notice notice-success"><p>' . esc_html($labels[$done]) . '</p></div>';
		}
		echo '<table class="widefat striped" style="max-width:700px"><tbody>';
		echo '<tr><td>Dernier scan</td><td>' . (!empty($state['last_scan']) ? esc_html(wp_date('d/m/Y H:i', $state['last_scan'])) : 'jamais') . (isset($state['scan_time']) ? ' (' . esc_html($state['scan_time']) . ' s)' : '') . '</td></tr>';
		echo '<tr><td>Fichiers surveillés</td><td>' . (int) (isset($state['files_count']) ? $state['files_count'] : 0) . '</td></tr>';
		echo '<tr><td>Prochain scan</td><td>' . esc_html(($n = wp_next_scheduled(self::CRON_SCAN)) ? wp_date('d/m/Y H:i', $n) : 'non planifié') . '</td></tr>';
		echo '<tr><td>Mise à jour auto</td><td>' . esc_html(isset($state['update_result']) ? $state['update_result'] . ' (' . wp_date('d/m/Y H:i', $state['update_check']) . ')' : 'pas encore vérifiée') . '</td></tr>';
		echo '<tr><td>Destinataire</td><td>' . esc_html(defined('DCSK_EMAIL') ? DCSK_EMAIL : 'florian@digitalcorner.me') . (defined('DCSK_DISCORD_WEBHOOK') && DCSK_DISCORD_WEBHOOK ? ' + Discord' : '') . '</td></tr>';
		echo '<tr><td>Administrateurs</td><td>' . implode('<br>', array_map('esc_html', self::current_admins())) . '</td></tr>';
		echo '</tbody></table>';

		echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="margin:16px 0">';
		wp_nonce_field('dcsk_action');
		echo '<input type="hidden" name="action" value="dcsk_action">';
		echo '<button type="submit" name="do" value="scan" class="button button-primary">Lancer un scan</button> ';
		echo '<button type="submit" name="do" value="accept" class="button" onclick="return confirm(\'Valider TOUS les changements listés comme légitimes ?\');">Valider l\'état actuel</button> ';
		echo '<button type="submit" name="do" value="test" class="button">Envoyer un test d\'alerte</button>';
		echo '</form>';

		echo '<h2>Anomalies en attente (' . (count($files) + count($issues)) . ')</h2>';
		if (!$files && !$issues) {
			echo '<p>Aucune anomalie.</p>';
		}
		if ($issues) {
			echo '<ul style="color:#b32d2e">';
			foreach ($issues as $i) {
				echo '<li>' . esc_html($i) . '</li>';
			}
			echo '</ul>';
		}
		if ($files) {
			echo '<table class="widefat striped"><thead><tr><th>Changement</th><th>Fichier</th></tr></thead><tbody>';
			foreach (array_slice($files, 0, 300, true) as $path => $what) {
				echo '<tr><td>' . esc_html($what) . '</td><td><code>' . esc_html($path) . '</code></td></tr>';
			}
			echo '</tbody></table>';
			if (count($files) > 300) {
				echo '<p>... et ' . (count($files) - 300) . ' autre(s). Liste complète : <code>wp dcsk status</code></p>';
			}
		}

		echo '<h2>Journal</h2><table class="widefat striped"><tbody>';
		foreach (array_slice(self::get(self::OPT_LOG), 0, 60) as $e) {
			echo '<tr><td style="white-space:nowrap">' . esc_html(wp_date('d/m/Y H:i', $e['t'])) . '</td><td>' . esc_html($e['l']) . '</td><td>' . esc_html($e['m']) . '</td></tr>';
		}
		echo '</tbody></table></div>';
	}
}

/**
 * Commandes WP-CLI.
 */
if (defined('WP_CLI') && WP_CLI) {
	class DC_Security_Kit_CLI {

		/** Affiche l'état et les anomalies en attente. */
		public function status() {
			$state = get_option(DC_Security_Kit::OPT_STATE, array());
			$p = isset($state['pending']) ? $state['pending'] : array();
			WP_CLI::log('DC Security Kit ' . DCSK_VERSION);
			WP_CLI::log('Dernier scan : ' . (!empty($state['last_scan']) ? wp_date('d/m/Y H:i', $state['last_scan']) : 'jamais'));
			WP_CLI::log('Fichiers surveillés : ' . (isset($state['files_count']) ? $state['files_count'] : 0));
			foreach (isset($p['issues']) ? $p['issues'] : array() as $i) {
				WP_CLI::log('[CRITIQUE] ' . $i);
			}
			foreach (isset($p['files']) ? $p['files'] : array() as $path => $what) {
				WP_CLI::log('[' . $what . '] ' . $path);
			}
			if (empty($p['issues']) && empty($p['files'])) {
				WP_CLI::success('Aucune anomalie.');
			}
		}

		/** Lance un scan immédiat. */
		public function scan() {
			delete_transient('dcsk_lock');
			$r = DC_Security_Kit::run_scan(true);
			if (!empty($r['initial'])) {
				WP_CLI::success('Référence initiale enregistrée : ' . $r['files'] . ' fichiers.');
				return;
			}
			$this->status();
		}

		/** Valide l'état actuel comme référence. */
		public function accept() {
			$n = DC_Security_Kit::accept_all('WP-CLI');
			WP_CLI::success("État actuel validé : $n fichiers.");
		}

		/** Vérifie et installe immédiatement une nouvelle version signée. */
		public function update() {
			$r = DC_Security_Kit::check_update(true);
			if (strpos($r, 'refusée') === 0 || strpos($r, 'impossible') !== false || strpos($r, 'inaccessible') !== false || strpos($r, 'non configurée') !== false) {
				WP_CLI::error($r);
			}
			WP_CLI::success($r);
		}

		/** Envoie un message de test. */
		public function test() {
			DC_Security_Kit::alert('warning', 'test d\'alerte', 'Message de test envoyé par WP-CLI.');
			WP_CLI::success('Message de test envoyé.');
		}
	}
}

DC_Security_Kit::init();
