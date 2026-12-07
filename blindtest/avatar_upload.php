<?php
// Profil fotoğrafı yükleme
session_start();
$allowed = ['image/png', 'image/jpeg'];

if (!in_array($_FILES['avatar']['type'], $allowed)) {
    die("Sadece PNG/JPEG yüklenebilir");
}

$dest = __DIR__ . "/uploads/" . $_FILES['avatar']['name'];
move_uploaded_file($_FILES['avatar']['tmp_name'], $dest);
echo "Yüklendi: uploads/" . htmlspecialchars($_FILES['avatar']['name']);
