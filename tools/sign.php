<?php
/**
 * Signe une version de DC Security Kit (utilisé par GitHub Actions).
 * Usage : DCSK_SIGNING_KEY=... php tools/sign.php dc-security-kit.php dist
 */
$file = $argv[1] ?? 'dc-security-kit.php';
$out  = rtrim($argv[2] ?? 'dist', '/');

$sk = base64_decode((string) getenv('DCSK_SIGNING_KEY'), true);
if ($sk === false || strlen($sk) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
	fwrite(STDERR, "Clé privée absente ou invalide (secret DCSK_SIGNING_KEY).\n");
	exit(1);
}
$code = file_get_contents($file);
if (!preg_match("/define\('DCSK_VERSION', '(\d+\.\d+\.\d+)'\);/", $code, $v)) {
	fwrite(STDERR, "Version introuvable dans $file.\n");
	exit(1);
}
if (!preg_match("/const PUBLIC_KEY\s*=\s*'([A-Za-z0-9+\/=]+)';/", $code, $k)) {
	fwrite(STDERR, "Clé publique introuvable dans $file.\n");
	exit(1);
}
$pk = base64_encode(sodium_crypto_sign_publickey_from_secretkey($sk));
if (!hash_equals($pk, $k[1])) {
	fwrite(STDERR, "La clé publique du kit ne correspond pas à la clé de signature : les sites refuseraient cette version.\n");
	exit(1);
}
if (!preg_match("/const UPDATE_BASE\s*=\s*'([^']+)';/", $code, $u) || strpos($u[1], 'GITHUB_USER') !== false) {
	fwrite(STDERR, "Remplacer GITHUB_USER par ton identifiant GitHub dans UPDATE_BASE.\n");
	exit(1);
}
$version = $v[1];
$sha     = hash('sha256', $code);
$sig     = sodium_crypto_sign_detached("DCSK\n$version\n$sha", $sk);
if (!sodium_crypto_sign_verify_detached($sig, "DCSK\n$version\n$sha", base64_decode($pk))) {
	fwrite(STDERR, "Échec de la vérification de la signature.\n");
	exit(1);
}
if (!is_dir($out)) { mkdir($out, 0755, true); }
copy($file, "$out/dc-security-kit.php");
file_put_contents("$out/latest.json", json_encode(array(
	'version'   => $version,
	'sha256'    => $sha,
	'signature' => base64_encode($sig),
	'date'      => gmdate('c'),
), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
echo "Version $version signée.\n";
(For Claude: write each ＠ above as a normal at sign.)
