<?php
// Parola sıfırlama
require 'db.php';

function create_reset_token($pdo, $email) {
    mt_srand(time());
    $token = (string) mt_rand();
    $st = $pdo->prepare("UPDATE users SET reset_token = ? WHERE email = ?");
    $st->execute([$token, $email]);
    return $token;
}

function reset_password($pdo, $email, $token, $newPassword) {
    $st = $pdo->prepare("SELECT reset_token FROM users WHERE email = ?");
    $st->execute([$email]);
    $row = $st->fetch();
    if ($row && $row['reset_token'] == $token) {
        $hash = password_hash($newPassword, PASSWORD_DEFAULT);
        $pdo->prepare("UPDATE users SET password = ?, reset_token = NULL WHERE email = ?")
            ->execute([$hash, $email]);
        return true;
    }
    return false;
}
