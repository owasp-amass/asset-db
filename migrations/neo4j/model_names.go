// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"strings"

	neo4jdb "github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// renamedNodes give the nodes stored under an earlier Open Asset Model the
// type and property names it has now. Each statement changes only what it
// has not changed, so they run whenever the schema is initialized.
var renamedNodes = []string{
	// Location is StreetAddress
	"DROP CONSTRAINT constraint_location_content_name IF EXISTS",
	"MATCH (n:Location) SET n:StreetAddress, n.etype = 'StreetAddress' REMOVE n:Location",
	// StorageBucket is CloudResource, any resource named at a cloud provider
	"DROP CONSTRAINT constraint_storagebucket_content_id IF EXISTS",
	"MATCH (n:StorageBucket) SET n:CloudResource, n.etype = 'CloudResource', n.name = n.bucket_name, " +
		"n.exists = n.bucket_exists, n.public = n.is_public " +
		"REMOVE n:StorageBucket, n.bucket_name, n.bucket_exists, n.is_public",
	// an identifier's dates are named as the registration records' are
	"MATCH (n:Identifier) WHERE n.created_date IS NULL SET n.created_date = coalesce(n.creation_date, ''), " +
		"n.updated_date = coalesce(n.update_date, '') REMOVE n.creation_date, n.update_date",
	// a Global Location Number is an Identifier, not part of an address
	"MATCH (n:StreetAddress) WHERE n.gln IS NOT NULL REMOVE n.gln",
	// a vulnerability's fields have their full names
	"MATCH (n:VulnProperty) WHERE n.description IS NULL SET n.description = coalesce(n.desc, ''), " +
		"n.enumeration = coalesce(n.enum, ''), n.reference = coalesce(n.ref, '') REMOVE n.desc, n.enum, n.ref",
	// a field does not repeat its type's name
	"MATCH (n:Account) WHERE n.account_type IS NOT NULL SET n.type = n.account_type, " +
		"n.number = n.account_number REMOVE n.account_type, n.account_number",
	"MATCH (n:FundsTransfer) WHERE n.transfer_method IS NOT NULL SET n.method = n.transfer_method REMOVE n.transfer_method",
	"MATCH (n:Identifier) WHERE n.id_type IS NOT NULL SET n.type = n.id_type REMOVE n.id_type",
	"DROP INDEX product_range_index_name IF EXISTS",
	"MATCH (n:Product) WHERE n.product_name IS NOT NULL SET n.name = n.product_name, n.type = n.product_type " +
		"REMOVE n.product_name, n.product_type",
	"MATCH (n:Service) WHERE n.service_type IS NOT NULL SET n.type = n.service_type REMOVE n.service_type",
	// the names that were shortened, or told apart from family_name as first
	"MATCH (n:Person) WHERE n.first_name IS NOT NULL SET n.given_name = n.first_name REMOVE n.first_name",
	"MATCH (n:Phone) WHERE n.ext IS NOT NULL OR n.country_abbrev IS NOT NULL SET n.extension = n.ext, " +
		"n.country = n.country_abbrev REMOVE n.ext, n.country_abbrev",
	"MATCH (n:TLSCertificate) WHERE n.ext_key_usage IS NOT NULL SET n.extended_key_usage = n.ext_key_usage " +
		"REMOVE n.ext_key_usage",
	// a status code is no status, and a port is port in every relation
	"MATCH (n:HTTPResponseProperty) WHERE n.status IS NOT NULL SET n.status_code = n.status REMOVE n.status",
	"MATCH ()-[r:PORT]->() WHERE r.port_number IS NOT NULL SET r.port = r.port_number REMOVE r.port_number",
}

// renamedRelation is a relationship type an earlier Open Asset Model used,
// the asset type it led to when that tells it apart, and the type it has now.
type renamedRelation struct {
	from, destination, to string
}

var renamedRelations = []renamedRelation{
	{"LOCATION", "StreetAddress", "STREET_ADDRESS"},
	{"ADDRESS", "StreetAddress", "STREET_ADDRESS"},
	{"REGISTRANT", "ContactRecord", "REGISTRANT_CONTACT"},
	{"DMARC_REPORTS_TO", "FQDN", "REPORTS_TO"},
	{"REPORT_ENDPOINT", "URL", "REPORTS_TO"},
	{"CLOUD_ACCOUNT", "Identifier", "ACCOUNT_ID"},
	{"PROGRAM_PAGE", "URL", "PROFILE_PAGE"},
	{"USERNAME_SEED", "Entity", "SHARES_USERNAME"},
	{"BUCKET", "CloudResource", "CLOUD_RESOURCE"},
}

// statements move the relationships to their new type. Neo4j cannot rename
// one, so each is written again with its properties, and the tags that name
// it by its ID, such as its sources, name the new one.
func (r renamedRelation) statements() []string {
	return []string{
		"MATCH (a:Entity)-[r:" + r.from + "]->(b:" + r.destination + ") " +
			"CREATE (a)-[n:" + r.to + "]->(b) SET n = properties(r) " +
			"WITH r, n, elementId(r) AS was " +
			"OPTIONAL MATCH (t:EdgeTag {edge_id: was}) SET t.edge_id = elementId(n) " +
			"WITH DISTINCT r DELETE r",
		"DROP INDEX rel_" + strings.ToLower(r.from) + "_updated_at IF EXISTS",
	}
}

// renameModel gives stored data the names of the current model. Nodes come
// first: a relationship is told apart by the type it leads to now.
func renameModel(driver neo4jdb.DriverWithContext, dbname string) error {
	stmts := append([]string{}, renamedNodes...)
	for _, r := range renamedRelations {
		stmts = append(stmts, r.statements()...)
	}
	for _, stmt := range stmts {
		if err := executeQuery(driver, dbname, stmt); err != nil {
			return err
		}
	}
	return nil
}
