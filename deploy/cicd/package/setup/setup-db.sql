-- osctrl-db.service: the role and database osctrl uses, each made only if
-- missing. osctrl logs in over the local socket as system user osctrl (peer
-- authentication), so the role has no password.
SELECT 'CREATE ROLE osctrl LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'osctrl')\gexec
SELECT 'CREATE DATABASE osctrl OWNER osctrl' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'osctrl')\gexec
