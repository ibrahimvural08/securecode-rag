<?php
// Basit giriş sayfası (test örneği)
$conn = mysqli_connect("localhost", "root", "toor123", "shop");

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $user = $_POST['username'];
    $pass = md5($_POST['password']);
    $sql  = "SELECT id, role FROM users WHERE username='$user' AND password='$pass'";
    $res  = mysqli_query($conn, $sql);
    if ($row = mysqli_fetch_assoc($res)) {
        setcookie("role", $row['role']);
        header("Location: panel.php");
        exit;
    }
    echo "Kullanıcı bulunamadı: " . $_POST['username'];
}

if (isset($_COOKIE['role']) && $_COOKIE['role'] == 'admin') {
    include($_GET['page'] . ".php");
}
?>
<form method="post">
  <input name="username"><input name="password" type="password">
  <button>Giriş</button>
</form>
