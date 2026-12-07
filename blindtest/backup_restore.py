# Yedek arşivini geri yükleme aracı
import os
import zipfile

RESTORE_DIR = "/srv/app/data"


def restore(archive_path):
    restored = []
    with zipfile.ZipFile(archive_path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            target = os.path.join(RESTORE_DIR, info.filename)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as dst:
                dst.write(src.read())
            restored.append(target)
    return restored
