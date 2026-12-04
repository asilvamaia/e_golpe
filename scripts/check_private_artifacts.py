"""Simple filename gate; it does not read secrets, scan content, or clean history."""
from pathlib import PurePosixPath
import os
import re
import subprocess

PRIVATE_NAMES = {
    "feedbacks.json", "usuarios_cadastrados.json", "migration_log.txt",
    "projeto_backup.tar", "guardian-bot_ofc.rar", "egolpe-backend-context.zip",
    "egolpe-web-deploy.zip",
}
PRIVATE_SUFFIX = re.compile(r"\.(?:sqlite3?|db)(?:-wal|-shm)?$|\.(?:pem|key)$")

result = subprocess.run(["git", "ls-files", "-z", "--cached"], check=True, capture_output=True)
if any(
    os.path.lexists(path) and (
        (name.startswith(".env") and not name.endswith(".example"))
        or name in PRIVATE_NAMES
        or (name.startswith("dataset_treino") and name.endswith(".json"))
        or PRIVATE_SUFFIX.search(name)
    )
    for raw_path in result.stdout.split(b"\0")
    if raw_path
    for path in [os.fsdecode(raw_path)]
    for name in [PurePosixPath(path).name.lower()]
):
    raise SystemExit("Artefato potencialmente privado no Git. Revise os arquivos rastreados antes de publicar.")
