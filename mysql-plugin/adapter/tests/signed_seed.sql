DELETE FROM records WHERE domain_id IN (2, 3);
DELETE FROM domains WHERE id IN (2, 3);

INSERT INTO domains (id, name, type) VALUES (2, 'signed.example', 'NATIVE');

INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled, auth) VALUES
  (2, 'signed.example', 'SOA', 'ns1.signed.example. hostmaster.signed.example. 2024010101 7200 3600 1209600 300', 3600, 0, 0, 1),
  (2, 'signed.example', 'NS', 'ns1.signed.example.', 3600, 0, 0, 1),
  (2, 'signed.example', 'DNSKEY', '257 3 13 AwEAAQ==', 3600, 0, 0, 1),
  (2, 'signed.example', 'RRSIG', 'SOA 13 2 3600 20300101000000 20200101000000 12345 signed.example. AAAA', 3600, 0, 0, 1),
  (2, 'signed.example', 'NSEC', 'www.signed.example. SOA NS DNSKEY RRSIG NSEC', 3600, 0, 0, 1),
  (2, 'signed.example', 'RRSIG', 'NSEC 13 2 3600 20300101000000 20200101000000 12345 signed.example. AAAA', 3600, 0, 0, 1),
  (2, 'ns1.signed.example', 'A', '192.0.2.80', 3600, 0, 0, 1),
  (2, 'ns1.signed.example', 'RRSIG', 'A 13 3 3600 20300101000000 20200101000000 12345 signed.example. AAAA', 3600, 0, 0, 1),
  (2, 'ns1.signed.example', 'NSEC', 'signed.example. A RRSIG NSEC', 3600, 0, 0, 1),
  (2, 'ns1.signed.example', 'RRSIG', 'NSEC 13 3 3600 20300101000000 20200101000000 12345 signed.example. AAAA', 3600, 0, 0, 1),
  (2, 'www.signed.example', 'A', '192.0.2.81', 300, 0, 0, 1),
  (2, 'www.signed.example', 'RRSIG', 'A 13 3 300 20300101000000 20200101000000 12345 signed.example. AAAA', 300, 0, 0, 1),
  (2, 'www.signed.example', 'NSEC', 'signed.example. A RRSIG NSEC', 300, 0, 0, 1),
  (2, 'www.signed.example', 'RRSIG', 'NSEC 13 3 300 20300101000000 20200101000000 12345 signed.example. AAAA', 300, 0, 0, 1);

INSERT INTO domains (id, name, type) VALUES (3, 'nsec3.example', 'NATIVE');

INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled, auth) VALUES
  (3, 'nsec3.example', 'SOA', 'ns1.nsec3.example. hostmaster.nsec3.example. 2024010101 7200 3600 1209600 300', 3600, 0, 0, 1),
  (3, 'nsec3.example', 'NS', 'ns1.nsec3.example.', 3600, 0, 0, 1),
  (3, 'nsec3.example', 'DNSKEY', '257 3 13 AwEAAQ==', 3600, 0, 0, 1),
  (3, 'nsec3.example', 'RRSIG', 'SOA 13 2 3600 20300101000000 20200101000000 12345 nsec3.example. AAAA', 3600, 0, 0, 1),
  (3, 'nsec3.example', 'NSEC3PARAM', '1 0 0 -', 3600, 0, 0, 1),
  (3, 'krsatb3pjbkrjutskf89t5ms899d2udp.nsec3.example', 'NSEC3', '1 0 0 - M0RJVNUVJO5M8AVPLR4U8I6AMU23N1A5 SOA NS DNSKEY RRSIG NSEC3PARAM', 3600, 0, 0, 1),
  (3, 'krsatb3pjbkrjutskf89t5ms899d2udp.nsec3.example', 'RRSIG', 'NSEC3 13 3 3600 20300101000000 20200101000000 12345 nsec3.example. AAAA', 3600, 0, 0, 1),
  (3, 'dijg48ij5eb81n7a79n7loen1at85fi6.nsec3.example', 'NSEC3', '1 0 0 - KRSATB3PJBKRJUTSKF89T5MS899D2UDP A RRSIG', 3600, 0, 0, 1),
  (3, 'dijg48ij5eb81n7a79n7loen1at85fi6.nsec3.example', 'RRSIG', 'NSEC3 13 3 3600 20300101000000 20200101000000 12345 nsec3.example. AAAA', 3600, 0, 0, 1),
  (3, 'www.nsec3.example', 'A', '192.0.2.82', 300, 0, 0, 1),
  (3, 'www.nsec3.example', 'RRSIG', 'A 13 3 300 20300101000000 20200101000000 12345 nsec3.example. AAAA', 300, 0, 0, 1),
  (3, 'm0rjvnuvjo5m8avplr4u8i6amu23n1a5.nsec3.example', 'NSEC3', '1 0 0 - DIJG48IJ5EB81N7A79N7LOEN1AT85FI6 A RRSIG', 300, 0, 0, 1),
  (3, 'm0rjvnuvjo5m8avplr4u8i6amu23n1a5.nsec3.example', 'RRSIG', 'NSEC3 13 3 300 20300101000000 20200101000000 12345 nsec3.example. AAAA', 300, 0, 0, 1);
