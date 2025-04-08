///
/// NODES
///

// Threat Actor
CREATE CONSTRAINT FOR (actor:Actor) REQUIRE actor.name IS UNIQUE;

// CVE
CREATE CONSTRAINT FOR (cve:CVE) REQUIRE cve.id IS UNIQUE;

// CWE
CREATE CONSTRAINT FOR (cwe:CWE) REQUIRE cwe.id IS UNIQUE;

// todo - other nodes

///
/// RELATIONSHIPS
///

// actor <> actor (alias)
CREATE (actor)-[:ALSO_KNOWN_AS]->(actor)

// actor <> CVE
CREATE (actor)-[:EXPLOITS]->(cve)
CREATE (cve)-[:EXPLOITED_BY]->(actor)

// CVE <> CWE
CREATE (cve)-[:ASSOCIATED_WITH]->(cwe)
CREATE (cwe)-[:ASSOCIATED_WITH]->(cve)