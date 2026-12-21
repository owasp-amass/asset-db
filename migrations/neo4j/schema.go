// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"context"

	neo4jdb "github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// InitializeSchema creates the database if it is missing (CreateDatabase),
// then its constraints and indexes.
func InitializeSchema(driver neo4jdb.DriverWithContext, dbname string) error {
	CreateDatabase(driver, dbname)

	err := executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_entities_entity_id IF NOT EXISTS FOR (n:Entity) REQUIRE n.entity_id IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE INDEX entities_range_index_etype IF NOT EXISTS FOR (n:Entity) ON (n.etype)")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE INDEX entities_range_index_updated_at IF NOT EXISTS FOR (n:Entity) ON (n.updated_at)")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_enttag_tag_id IF NOT EXISTS FOR (n:EntityTag) REQUIRE n.tag_id IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE INDEX enttag_range_index_ttype IF NOT EXISTS FOR (n:EntityTag) ON (n.ttype)")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE INDEX enttag_range_index_updated_at IF NOT EXISTS FOR (n:EntityTag) ON (n.updated_at)")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE INDEX enttag_range_index_entity_id IF NOT EXISTS FOR (n:EntityTag) ON (n.entity_id)")
	if err != nil {
		return err
	}

	// Value searches (repository.ValueFinder) select tags by property name.
	err = executeQuery(driver, dbname, "CREATE INDEX enttag_range_index_property_name IF NOT EXISTS FOR (n:EntityTag) ON (n.property_name)")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_edgetag_tag_id IF NOT EXISTS FOR (n:EdgeTag) REQUIRE n.tag_id IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE INDEX edgetag_range_index_ttype IF NOT EXISTS FOR (n:EdgeTag) ON (n.ttype)")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE INDEX edgetag_range_index_updated_at IF NOT EXISTS FOR (n:EdgeTag) ON (n.updated_at)")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE INDEX edgetag_range_index_edge_id IF NOT EXISTS FOR (n:EdgeTag) ON (n.edge_id)")
	if err != nil {
		return err
	}

	if err := tagSources(driver, dbname); err != nil {
		return err
	}
	if err := relationTimeIndexes(driver, dbname); err != nil {
		return err
	}
	return entitiesContentIndexes(driver, dbname)
}

// tagSourceStatements give every tag the collector it was written by
// (source) as part of its identity: a tag stored before names none (empty).
// A vulnerability's own data source, kept as source before, moves to
// data_source first. Each statement changes only tags it has not changed.
var tagSourceStatements = []string{
	"MATCH (p:VulnProperty) WHERE p.data_source IS NULL SET p.data_source = coalesce(p.source, ''), p.source = ''",
	"MATCH (p:EntityTag) WHERE p.source IS NULL AND p.ttype <> 'SourceProperty' SET p.source = ''",
	"MATCH (p:EdgeTag) WHERE p.source IS NULL AND p.ttype <> 'SourceProperty' SET p.source = ''",
}

func tagSources(driver neo4jdb.DriverWithContext, dbname string) error {
	for _, stmt := range tagSourceStatements {
		if err := executeQuery(driver, dbname, stmt); err != nil {
			return err
		}
	}
	return nil
}

func entitiesContentIndexes(driver neo4jdb.DriverWithContext, dbname string) error {
	err := executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_account_content_unique_id IF NOT EXISTS FOR (n:Account) REQUIRE n.unique_id IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_autnum_content_handle IF NOT EXISTS FOR (n:AutnumRecord) REQUIRE n.handle IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_autnum_content_number IF NOT EXISTS FOR (n:AutnumRecord) REQUIRE n.number IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_autsys_content_number IF NOT EXISTS FOR (n:AutonomousSystem) REQUIRE n.number IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_contact_record_content_discovered_at IF NOT EXISTS FOR (n:ContactRecord) REQUIRE n.discovered_at IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_domainrec_content_domain IF NOT EXISTS FOR (n:DomainRecord) REQUIRE n.domain IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_file_content_url IF NOT EXISTS FOR (n:File) REQUIRE n.url IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_fqdn_content_name IF NOT EXISTS FOR (n:FQDN) REQUIRE n.name IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_ft_content_unique_id IF NOT EXISTS FOR (n:FundsTransfer) REQUIRE n.unique_id IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_geolocation_content_unique_id IF NOT EXISTS FOR (n:GeoLocation) REQUIRE n.unique_id IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_identifier_content_unique_id IF NOT EXISTS FOR (n:Identifier) REQUIRE n.unique_id IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_ipaddr_content_address IF NOT EXISTS FOR (n:IPAddress) REQUIRE n.address IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE INDEX ipnetrec_range_index_cidr IF NOT EXISTS FOR (n:IPNetRecord) ON (n.cidr)")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_ipnetrec_content_handle IF NOT EXISTS FOR (n:IPNetRecord) REQUIRE n.handle IS UNIQUE")
	if err != nil {
		return err
	}

	// Location was renamed StreetAddress: relabel the nodes stored under the
	// old name, replace its constraint, and give the plain address relations
	// their one label, STREET_ADDRESS (they were LOCATION and, from a Person,
	// ADDRESS). Each statement is idempotent.
	err = executeQuery(driver, dbname, "DROP CONSTRAINT constraint_location_content_name IF EXISTS")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "MATCH (n:Location) SET n:StreetAddress, n.etype = 'StreetAddress' REMOVE n:Location")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_streetaddress_content_name IF NOT EXISTS FOR (n:StreetAddress) REQUIRE n.address IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "MATCH (a)-[r:LOCATION|ADDRESS]->(b:StreetAddress) CREATE (a)-[n:STREET_ADDRESS]->(b) SET n = properties(r) DELETE r")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_netblock_content_cidr IF NOT EXISTS FOR (n:Netblock) REQUIRE n.cidr IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_org_content_id IF NOT EXISTS FOR (n:Organization) REQUIRE n.unique_id IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE INDEX org_range_index_name IF NOT EXISTS FOR (n:Organization) ON (n.name)")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE INDEX org_range_index_legal_name IF NOT EXISTS FOR (n:Organization) ON (n.legal_name)")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_person_content_id IF NOT EXISTS FOR (n:Person) REQUIRE n.unique_id IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE INDEX person_range_index_full_name IF NOT EXISTS FOR (n:Person) ON (n.full_name)")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_phone_content_e164 IF NOT EXISTS FOR (n:Phone) REQUIRE n.e164 IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_phone_content_raw IF NOT EXISTS FOR (n:Phone) REQUIRE n.raw IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_product_content_id IF NOT EXISTS FOR (n:Product) REQUIRE n.unique_id IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE INDEX product_range_index_name IF NOT EXISTS FOR (n:Product) ON (n.product_name)")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_productrelease_content_name IF NOT EXISTS FOR (n:ProductRelease) REQUIRE n.name IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_service_content_id IF NOT EXISTS FOR (n:Service) REQUIRE n.unique_id IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_storagebucket_content_id IF NOT EXISTS FOR (n:StorageBucket) REQUIRE n.unique_id IS UNIQUE")
	if err != nil {
		return err
	}

	// A serial number is unique per issuer only (RFC 5280): certificates are
	// found by serial number, issuer and key identifiers, and the serial
	// number is indexed, not unique.
	// range searches over addresses and netblocks
	err = executeQuery(driver, dbname, "CREATE INDEX ipaddr_range_index_ip_key IF NOT EXISTS FOR (n:IPAddress) ON (n.ip_key)")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE INDEX netblock_range_index_first_key IF NOT EXISTS FOR (n:Netblock) ON (n.first_key)")
	if err != nil {
		return err
	}

	// collection runs, from any tool
	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_collection_run_id IF NOT EXISTS FOR (n:CollectionRun) REQUIRE n.run_id IS UNIQUE")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE INDEX collection_run_range_index_started_at IF NOT EXISTS FOR (n:CollectionRun) ON (n.started_at)")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "DROP CONSTRAINT constraint_tls_content_serial_number IF EXISTS")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE INDEX tls_range_index_serial_number IF NOT EXISTS FOR (n:TLSCertificate) ON (n.serial_number)")
	if err != nil {
		return err
	}

	// Value searches (repository.ValueFinder) match certificates by key identifier.
	err = executeQuery(driver, dbname, "CREATE INDEX tls_range_index_subject_key_id IF NOT EXISTS FOR (n:TLSCertificate) ON (n.subject_key_id)")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE INDEX tls_range_index_authority_key_id IF NOT EXISTS FOR (n:TLSCertificate) ON (n.authority_key_id)")
	if err != nil {
		return err
	}

	err = executeQuery(driver, dbname, "CREATE CONSTRAINT constraint_url_content_url IF NOT EXISTS FOR (n:URL) REQUIRE n.url IS UNIQUE")
	if err != nil {
		return err
	}
	return nil
}

func executeQuery(driver neo4jdb.DriverWithContext, dbname, query string) error {
	_, err := neo4jdb.ExecuteQuery(context.Background(), driver,
		query, nil, neo4jdb.EagerResultTransformer, neo4jdb.ExecuteQueryWithDatabase(dbname))
	return err
}
