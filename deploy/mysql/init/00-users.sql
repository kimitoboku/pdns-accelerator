-- Test-environment databases and users. Change all passwords before reuse.

CREATE DATABASE IF NOT EXISTS poweradmin
  CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
CREATE DATABASE IF NOT EXISTS pdns_test
  CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;

CREATE USER IF NOT EXISTS 'poweradmin'@'%' IDENTIFIED BY 'poweradmin-password';
CREATE USER IF NOT EXISTS 'pdns'@'%' IDENTIFIED BY 'pdns-password';
CREATE USER IF NOT EXISTS 'accelerator'@'%' IDENTIFIED BY 'accelerator-password';

GRANT ALL PRIVILEGES ON poweradmin.* TO 'poweradmin'@'%';
GRANT ALL PRIVILEGES ON pdns.* TO 'poweradmin'@'%';
GRANT ALL PRIVILEGES ON pdns.* TO 'pdns'@'%';
GRANT ALL PRIVILEGES ON pdns_test.* TO 'pdns'@'%';
GRANT SELECT ON pdns.* TO 'accelerator'@'%';

FLUSH PRIVILEGES;
