<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/csrf.php';
require_once __DIR__ . '/../src/users.php';

start_secure_session();
$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require();

    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    if ($username === '' || mb_strlen($username) > 50 || strlen($password) < 6) {
        http_response_code(422);
        $error = 'Invalid username or password (min 6 chars).';
    } elseif (!user_create($username, $password)) {
        http_response_code(409);
        $error = 'Username already taken.';
    } else {
        header('Location: login.php?registered=1', true, 302);
        exit;
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Register</title></head>
<body>
<h1>Register</h1>
<?php if ($error): ?><p style="color:red"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p><?php endif; ?>
<form method="post" action="register.php">
    <?= csrf_field() ?>
    <label>Username <input type="text" name="username" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Register</button>
</form>
<p><a href="login.php">Login</a></p>
</body>
</html>
