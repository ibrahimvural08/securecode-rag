<?php
// Profile photo upload
session_start();
$allowed = ['image/png', 'image/jpeg'];

if (!in_array($_FILES['avatar']['type'], $allowed)) {
    die("Only PNG/JPEG files can be uploaded");
}

$dest = __DIR__ . "/uploads/" . $_FILES['avatar']['name'];
move_uploaded_file($_FILES['avatar']['tmp_name'], $dest);
echo "Uploaded: uploads/" . htmlspecialchars($_FILES['avatar']['name']);
