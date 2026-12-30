# Backup and restore

`osctrl-cli` copies the osctrl database, and carves in S3, to one file and back. It works the same
on PostgreSQL, MySQL and SQLite, needs no other tools, and can restore a backup
into a different kind of database than it came from.

## What is in a backup

Every osctrl table: environments, hosts, users and permissions, tags, queries,
configuration history, settings, extensions with their files, carves, alerts, the
audit log and the osquery logs. If carves are stored in S3, their files are copied
from there too.

What is **not** in it, to keep separately:

| What | Why it matters |
| --- | --- |
| `api.yml`, `tls.yml`, or the flags and environment variables you use | The services need them to start. With a new JWT secret everyone signs in again and API tokens stop working |
| TLS certificates and keys of nginx or the services | Hosts only trust the certificate they were enrolled with |
| A separate logging database | `backup` reads one database, the one you give it |
| Redis | Caches and recent activity, which osctrl rebuilds |

**A backup holds every secret of osctrl**: enrollment secrets, password hashes,
second-factor secrets, and the credentials of alert channels and log
destinations. The file is readable only by the user who made it, and it is not
encrypted. Encrypt it before it leaves the machine.

## Make a backup

```bash
osctrl-cli --db --db-file /opt/osctrl/config/api.yml backup --file osctrl-2026-12-29.backup
```

- The backup is of one moment, and the services can keep running. On SQLite,
  their writes wait for the backup and fail after five seconds: stop the
  services if it takes longer than that.
- `--skip-logs` leaves out the osquery status, result and query logs, usually
  most of the database. The audit log stays in.
- `--skip-carves` leaves out the files of carves in S3, and keeps their records.
  Use it if the bucket has its own versioning or replication.
- An existing file is never replaced. A backup that fails leaves no file.
- The database user only needs to read.

`--file -` writes to standard output, for example to encrypt it on the way:

```bash
osctrl-cli --db --db-file /opt/osctrl/config/api.yml --silent backup --file - | gpg --encrypt --recipient ops@example.com > osctrl.backup.gpg
```

In a script, use `set -o pipefail`, or a failed backup looks like a good one.

### Carves in S3

`backup` and `restore` read the `carver` section of the file given to
`--db-file`, or the `CARVER_*` environment variables of the services if the file
has none. Without either, `backup` warns that the files in S3 are not in it.

- The files are downloaded after the database is read, so a long download does not
  hold the database. S3 may charge for it.
- The credentials need `s3:GetObject`, and `s3:ListBucket` to tell a missing file
  from a forbidden one. `restore` also needs `s3:PutObject`.
- Files that are missing in S3 do not stop the backup. It says how many there are,
  and `osctrl-cli carve orphans --env <env>` lists them.

A daily backup that keeps two weeks, as `/etc/cron.daily/osctrl-backup`:

```bash
#!/bin/sh
set -e
cd /var/backups/osctrl
/opt/osctrl/bin/osctrl-cli --db --db-file /opt/osctrl/config/api.yml --silent backup --file "osctrl-$(date +%F).backup"
find . -name 'osctrl-*.backup' -mtime +14 -delete
```

Copy the files to another machine. A backup next to the database is lost with it.

## Restore

1. Stop `osctrl-tls` and `osctrl-api`.
2. Create an empty database, with a user that can create tables. `restore`
   refuses a database that already has osctrl data, and never deletes any.
3. Use the same version of `osctrl-cli` that made the backup, or a newer one.
   A newer one brings the data up to date.
4. Check the file and the database. This changes nothing:

   ```bash
   osctrl-cli --db --db-file /opt/osctrl/config/api.yml restore --file osctrl-2026-12-29.backup --dry-run
   ```

5. Restore:

   ```bash
   osctrl-cli --db --db-file /opt/osctrl/config/api.yml restore --file osctrl-2026-12-29.backup
   ```

6. Start with an empty Redis, or one that never served osctrl, so the services
   do not use what they remember of the old database.
7. Put back the configuration files and certificates, and start the services.

`restore` reads the whole file and compares every table and the files of carves
with the checksums in its manifest before it writes. All rows go in together: if
it fails, for example because the disk is full, none stay and you can run it again.

Files of carves go to the bucket in the `carver` section, which can be another one
than they came from. Files that are already there stay, and `restore` stops if one
of them is different. With `--skip-carves` nothing is written to S3, and the
records keep pointing to the old bucket.

Hosts keep their keys and carry on without enrolling again.

### After a restore

osctrl is back to the moment of the backup, so whatever changed since then has to
be done again. Check these first:

- **Users** disabled or removed since the backup can sign in again, with their
  old permissions.
- **Secrets** rotated since the backup are the old ones again.
- **Queries, carves and console sessions** that were active are active again, and
  hosts may run them a second time. Expire or complete those you do not want.
- **Hosts enrolled** since the backup are unknown and enroll again.

## Look inside a backup

The file is a gzipped tar. Its last entry describes it: the version of osctrl,
the environments, and the rows and SHA-256 of each table and of the files of
carves.

```bash
tar -xzOf osctrl-2026-12-29.backup manifest.json
```

## Practice

A backup nobody has restored is a guess. Every few months, and after changing how
you make them, restore the newest one into a new database on a test machine:

1. Restore it there, with the steps above.
2. Start the services against it, on addresses your hosts do not use.
3. Sign in. Check that the environments, the number of hosts and the newest audit
   log entries are what you expect.
4. Download a carve and an extension, if you use them. For carves in S3, use a
   separate bucket, and run `osctrl-cli carve orphans --env <env>`: it also lists
   carves whose files are missing.
5. Write down how long it took, then delete the database and the file.

Restoring took 11 seconds for 300,000 log rows and 77 MB of carves into
PostgreSQL on a laptop. Time yours: it is how long osctrl would be down.
