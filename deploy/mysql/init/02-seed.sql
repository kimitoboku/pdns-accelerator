-- Unsigned fixture zone for manual SQL reference adapter experiments.
INSERT INTO domains (id, name, type) VALUES (1, 'example.com', 'NATIVE');

INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled, auth) VALUES
  (1, 'example.com', 'SOA', 'ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300', 3600, 0, 0, 1),
  (1, 'example.com', 'NS', 'ns1.example.com.', 3600, 0, 0, 1),
  (1, 'ns1.example.com', 'A', '192.0.2.53', 3600, 0, 0, 1),
  (1, 'example.com', 'A', '192.0.2.1', 300, 0, 0, 1),
  (1, 'www.example.com', 'A', '192.0.2.10', 300, 0, 0, 1),
  (1, 'alias.example.com', 'CNAME', 'www.example.com.', 300, 0, 0, 1),
  (1, '*.wild.example.com', 'A', '192.0.2.99', 120, 0, 0, 1),
  (1, 'child.example.com', 'NS', 'ns.child.example.com.', 3600, 0, 0, 1),
  (1, 'ns.child.example.com', 'A', '192.0.2.54', 3600, 0, 0, 0),
  (1, 'dname.example.com', 'DNAME', 'target.example.net.', 300, 0, 0, 1),
  (1, 'deep.ent.example.com', 'A', '192.0.2.77', 60, 0, 0, 1);
