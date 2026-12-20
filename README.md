# Secure Delete Py

Overwrite and delete files without reading their existing contents into Python.
No third-party packages are required.

[日本語](#日本語) · [Behavior and troubleshooting](docs/behavior.md)

## Quick start

Use POSIX with directory-descriptor and `O_NOFOLLOW` support (tested on Linux;
native Windows is unsupported). Pick an explicit path you intend to delete,
in a directory tree no other process is modifying.

```sh
python secure-delete.py path [path ...]
```

- A directory target is processed recursively. The command refuses symbolic
  links, multiply linked files, and unsupported targets.
- An error can leave a file partially overwritten or some children deleted.
  The command reports errors even with `--NoDebug` and exits with status 1 if
  any target fails.
- Overwriting does not guarantee physical erasure on SSDs, copy-on-write
  filesystems or remapped sectors, and does not remove snapshots or backups.
  The OS may still retain copies in caches, swap or dumps.

See [behavior and troubleshooting](docs/behavior.md) for the overwrite passes,
target checks, benchmark command, and library requirements.

## 日本語

既存の内容をPythonに読み込まず、ファイルを上書きして削除します。
外部パッケージは不要です。Linuxで試験済みで、ネイティブWindowsには対応していません。

`python secure-delete.py path [path ...]` の `path` に、削除する対象を明示します。
ディレクトリは再帰処理します。他のプロセスが変更している場所には使わないでください。
失敗するまでに上書き・削除した内容は元に戻りません。
SSDなどでの物理的な完全消去や、スナップショット・バックアップの消去は保証しません。

[対象の条件、エラー処理、上書きの詳細](docs/behavior.md)
