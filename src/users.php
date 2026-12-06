<?php
declare(strict_types=1);

function users_db(): PDO
{
    static $pdo = null;
    if ($pdo === null) {
        $path = getenv('DB_PATH');
        if ($path === false || $path === '') {
            $dir = __DIR__ . '/../data';
            if (!is_dir($dir)) {
                mkdir($dir, 0777, true);
            }
            $path = $dir . '/app.sqlite';
        }
        $pdo = new PDO('sqlite:' . $path);
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL
            )'
        );
    }
    return $pdo;
}

function user_find_by_username(string $username): ?array
{
    $stmt = users_db()->prepare('SELECT id, username, password_hash FROM users WHERE username = :u');
    $stmt->execute([':u' => $username]);
    $row = $stmt->fetch();
    return $row ?: null;
}

function user_create(string $username, string $password): bool
{
    if (user_find_by_username($username) !== null) {
        return false;
    }
    $stmt = users_db()->prepare('INSERT INTO users (username, password_hash) VALUES (:u, :h)');
    return $stmt->execute([
        ':u' => $username,
        ':h' => password_hash($password, PASSWORD_DEFAULT),
    ]);
}

function user_verify(string $username, string $password): ?array
{
    $user = user_find_by_username($username);
    if ($user === null) {
        password_verify($password, '$2y$10$usesomesillystringforsaltedhashxxxxxxxxxxxxxxxxxxxxxxxxx');
