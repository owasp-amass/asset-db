// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/owasp-amass/asset-db/repository/clean"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamacct "github.com/owasp-amass/open-asset-model/account"
	oamcert "github.com/owasp-amass/open-asset-model/certificate"
	"github.com/owasp-amass/open-asset-model/contact"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamfile "github.com/owasp-amass/open-asset-model/file"
	oamfin "github.com/owasp-amass/open-asset-model/financial"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	"github.com/owasp-amass/open-asset-model/people"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

// CreateEntity implements the Repository interface.
func (r *PostgresRepository) CreateEntity(ctx context.Context, entity *dbt.Entity) (*dbt.Entity, error) {
	return r.CreateAsset(ctx, entity.Asset)
}

// CreateAsset implements the Repository interface.
func (r *PostgresRepository) CreateAsset(ctx context.Context, asset oam.Asset) (*dbt.Entity, error) {
	ctx = relaxed(ctx)
	eid, err := r.upsertAsset(ctx, asset)
	if err != nil {
		return nil, err
	}

	etype := normalizeType(string(asset.AssetType()))
	r.types.put(eid, etype)
	return r.fetchEntityOfType(ctx, eid, etype)
}

// upsertAsset upserts the asset through its type's function and returns the
// entity's ID.
func (r *PostgresRepository) upsertAsset(ctx context.Context, asset oam.Asset) (int64, error) {
	if err := clean.Asset(asset); err != nil {
		return 0, err
	}
	var eid int64
	var err error

	switch asset.AssetType() {
	case oam.Account:
		eid, err = r.upsertAccount(ctx, asset.(*oamacct.Account))
	case oam.AutnumRecord:
		eid, err = r.upsertAutnumRecord(ctx, asset.(*oamreg.AutnumRecord))
	case oam.AutonomousSystem:
		eid, err = r.upsertAutonomousSystem(ctx, asset.(*oamnet.AutonomousSystem))
	case oam.ContactRecord:
		eid, err = r.upsertContactRecord(ctx, asset.(*contact.ContactRecord))
	case oam.DomainRecord:
		eid, err = r.upsertDomainRecord(ctx, asset.(*oamreg.DomainRecord))
	case oam.File:
		eid, err = r.upsertFile(ctx, asset.(*oamfile.File))
	case oam.FQDN:
		eid, err = r.upsertFQDN(ctx, asset.(*oamdns.FQDN))
	case oam.FundsTransfer:
		eid, err = r.upsertFundsTransfer(ctx, asset.(*oamfin.FundsTransfer))
	case oam.GeoLocation:
		eid, err = r.upsertGeoLocation(ctx, asset.(*contact.GeoLocation))
	case oam.Identifier:
		eid, err = r.upsertIdentifier(ctx, asset.(*oamgen.Identifier))
	case oam.IPAddress:
		eid, err = r.upsertIPAddress(ctx, asset.(*oamnet.IPAddress))
	case oam.IPNetRecord:
		eid, err = r.upsertIPNetRecord(ctx, asset.(*oamreg.IPNetRecord))
	case oam.StreetAddress:
		eid, err = r.upsertStreetAddress(ctx, asset.(*contact.StreetAddress))
	case oam.Netblock:
		eid, err = r.upsertNetblock(ctx, asset.(*oamnet.Netblock))
	case oam.Organization:
		eid, err = r.upsertOrganization(ctx, asset.(*oamorg.Organization))
	case oam.Person:
		eid, err = r.upsertPerson(ctx, asset.(*people.Person))
	case oam.Phone:
		eid, err = r.upsertPhone(ctx, asset.(*contact.Phone))
	case oam.Product:
		eid, err = r.upsertProduct(ctx, asset.(*oamplat.Product))
	case oam.ProductRelease:
		eid, err = r.upsertProductRelease(ctx, asset.(*oamplat.ProductRelease))
	case oam.Service:
		eid, err = r.upsertService(ctx, asset.(*oamplat.Service))
	case oam.CloudResource:
		eid, err = r.upsertCloudResource(ctx, asset.(*oamplat.CloudResource))
	case oam.TLSCertificate:
		eid, err = r.upsertTLSCertificate(ctx, asset.(*oamcert.TLSCertificate))
	case oam.URL:
		eid, err = r.upsertURL(ctx, asset.(*oamurl.URL))
	default:
		return 0, fmt.Errorf("unsupported asset type %q", asset.AssetType())
	}
	return eid, err
}

// FindEntityById implements the Repository interface.
func (r *PostgresRepository) FindEntityById(ctx context.Context, id string) (*dbt.Entity, error) {
	entityId, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return nil, err
	}

	return r.idToEntity(ctx, entityId)
}

func (r *PostgresRepository) idToEntity(ctx context.Context, eid int64) (*dbt.Entity, error) {
	if etype, ok := r.types.get(eid); ok {
		return r.fetchEntityOfType(ctx, eid, etype)
	}

	e, err := r.fetchCompleteRepoEntity(ctx, eid)
	if err == nil {
		r.remember(e)
	}

	return e, err
}

// FindEntitiesByContent implements the Repository interface.
func (r *PostgresRepository) FindEntitiesByContent(ctx context.Context, atype oam.AssetType, since time.Time, limit int, filters dbt.ContentFilters) ([]*dbt.Entity, error) {
	ents, err := r.findByContent(ctx, string(atype), since, filters, limit)
	if err != nil {
		return nil, err
	}

	r.remember(ents...)
	if len(ents) == 0 {
		return nil, errors.New("zero entities found")
	}

	return ents, nil
}

// FindEntitiesByType implements the Repository interface.
func (r *PostgresRepository) FindEntitiesByType(ctx context.Context, atype oam.AssetType, since time.Time, limit int) ([]*dbt.Entity, error) {
	ents, err := r.findByType(ctx, string(atype), since, limit)
	if err != nil {
		return nil, err
	}

	r.remember(ents...)
	if len(ents) == 0 {
		return nil, errors.New("zero entities found")
	}

	return ents, nil
}

// findByContent finds entities for asset type with given filters (on the asset table).
// limit <= 0 => no explicit LIMIT.
func (r *PostgresRepository) findByContent(ctx context.Context, atype string, since time.Time, filters dbt.ContentFilters, limit int) ([]*dbt.Entity, error) {
	etype := normalizeType(atype)
	if etype == "" {
		return nil, fmt.Errorf("unknown asset type %q", atype)
	}
	if limit < 0 {
		return nil, errors.New("limit must be zero or greater")
	}

	switch etype {
	case "account":
		return r.findAccountsByContent(ctx, filters, since, limit)
	case "autnumrecord":
		return r.findAutnumRecordsByContent(ctx, filters, since, limit)
	case "autonomoussystem":
		return r.findAutonomousSystemsByContent(ctx, filters, since, limit)
	case "contactrecord":
		return r.findContactRecordsByContent(ctx, filters, since, limit)
	case "domainrecord":
		return r.findDomainRecordsByContent(ctx, filters, since, limit)
	case "file":
		return r.findFilesByContent(ctx, filters, since, limit)
	case "fqdn":
		return r.findFQDNsByContent(ctx, filters, since, limit)
	case "fundstransfer":
		return r.findFundsTransfersByContent(ctx, filters, since, limit)
	case "geolocation":
		return r.findGeoLocationsByContent(ctx, filters, since, limit)
	case "identifier":
		return r.findIdentifiersByContent(ctx, filters, since, limit)
	case "ipaddress":
		return r.findIPAddressesByContent(ctx, filters, since, limit)
	case "ipnetrecord":
		return r.findIPNetRecordsByContent(ctx, filters, since, limit)
	case "streetaddress":
		return r.findStreetAddressesByContent(ctx, filters, since, limit)
	case "netblock":
		return r.findNetblocksByContent(ctx, filters, since, limit)
	case "organization":
		return r.findOrganizationsByContent(ctx, filters, since, limit)
	case "person":
		return r.findPersonsByContent(ctx, filters, since, limit)
	case "phone":
		return r.findPhonesByContent(ctx, filters, since, limit)
	case "product":
		return r.findProductsByContent(ctx, filters, since, limit)
	case "productrelease":
		return r.findProductReleasesByContent(ctx, filters, since, limit)
	case "service":
		return r.findServicesByContent(ctx, filters, since, limit)
	case "cloudresource":
		return r.findCloudResourcesByContent(ctx, filters, since, limit)
	case "tlscertificate":
		return r.findTLSCertificatesByContent(ctx, filters, since, limit)
	case "url":
		return r.findURLsByContent(ctx, filters, since, limit)
	}

	return nil, fmt.Errorf("content search not implemented for asset type %q", atype)
}

// findByType returns up to `limit` Entities of the given asset type,
// ordered by most recently updated (DESC). Each Entity has its concrete Asset populated.
//
// If limit <= 0, it returns all (be careful on large datasets).
func (r *PostgresRepository) findByType(ctx context.Context, atype string, since time.Time, limit int) ([]*dbt.Entity, error) {
	etype := normalizeType(atype)
	if etype == "" {
		return nil, fmt.Errorf("unknown asset type %q", atype)
	}
	if since.IsZero() {
		return nil, fmt.Errorf("since time must be provided")
	}
	if limit < 0 {
		return nil, errors.New("limit must be zero or greater")
	}

	switch etype {
	case "account":
		return r.getAccountsUpdatedSince(ctx, since, limit)
	case "autnumrecord":
		return r.getAutnumRecordsUpdatedSince(ctx, since, limit)
	case "autonomoussystem":
		return r.getAutonomousSystemsUpdatedSince(ctx, since, limit)
	case "contactrecord":
		return r.getContactRecordsUpdatedSince(ctx, since, limit)
	case "domainrecord":
		return r.getDomainRecordsUpdatedSince(ctx, since, limit)
	case "file":
		return r.getFilesUpdatedSince(ctx, since, limit)
	case "fqdn":
		return r.getFQDNsUpdatedSince(ctx, since, limit)
	case "fundstransfer":
		return r.getFundsTransfersUpdatedSince(ctx, since, limit)
	case "geolocation":
		return r.getGeoLocationsUpdatedSince(ctx, since, limit)
	case "identifier":
		return r.getIdentifiersUpdatedSince(ctx, since, limit)
	case "ipaddress":
		return r.getIPAddressesUpdatedSince(ctx, since, limit)
	case "ipnetrecord":
		return r.getIPNetRecordsUpdatedSince(ctx, since, limit)
	case "streetaddress":
		return r.getStreetAddressesUpdatedSince(ctx, since, limit)
	case "netblock":
		return r.getNetblocksUpdatedSince(ctx, since, limit)
	case "organization":
		return r.getOrganizationsUpdatedSince(ctx, since, limit)
	case "person":
		return r.getPersonsUpdatedSince(ctx, since, limit)
	case "phone":
		return r.getPhonesUpdatedSince(ctx, since, limit)
	case "product":
		return r.getProductsUpdatedSince(ctx, since, limit)
	case "productrelease":
		return r.getProductReleasesUpdatedSince(ctx, since, limit)
	case "service":
		return r.getServicesUpdatedSince(ctx, since, limit)
	case "cloudresource":
		return r.getCloudResourcesUpdatedSince(ctx, since, limit)
	case "tlscertificate":
		return r.getTLSCertificatesUpdatedSince(ctx, since, limit)
	case "url":
		return r.getURLsUpdatedSince(ctx, since, limit)
	}

	return nil, fmt.Errorf("type search not implemented for asset type %q", atype)
}

func normalizeType(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

func (r *PostgresRepository) fetchEntityTypeAndRowID(ctx context.Context, eid int64) (string, int64, error) {
	var etype string
	var rowID int64

	j := NewRowJob(ctx,
		`SELECT e.etype_name, e.row_id FROM public.entity_get_by_id(@entity_id::bigint) AS e`,
		pgx.NamedArgs{"entity_id": eid}, func(row pgx.Row) error {
			return row.Scan(&etype, &rowID)
		},
	)

	r.rpool.Submit(j)
	if err := j.Wait(); err != nil {
		return "", 0, err
	}

	return etype, rowID, nil
}

func (r *PostgresRepository) fetchCompleteRepoEntity(ctx context.Context, eid int64) (*dbt.Entity, error) {
	etype, rid, err := r.fetchEntityTypeAndRowID(ctx, eid)
	if err != nil {
		return nil, err
	}

	return r.fetchEntityAssetByTableID(ctx, eid, etype, rid)
}

// fetchEntityAssetByTableID selects the concrete asset row and scans into its struct.
// Statements are prepared lazily and cached per table name.
func (r *PostgresRepository) fetchEntityAssetByTableID(ctx context.Context, entity_id int64, etype string, id int64) (*dbt.Entity, error) {
	switch etype {
	case "account":
		return r.fetchAccountByRowID(ctx, entity_id, id)
	case "autnumrecord":
		return r.fetchAutnumRecordByRowID(ctx, entity_id, id)
	case "autonomoussystem":
		return r.fetchAutonomousSystemByRowID(ctx, entity_id, id)
	case "contactrecord":
		return r.fetchContactRecordByRowID(ctx, entity_id, id)
	case "domainrecord":
		return r.fetchDomainRecordByRowID(ctx, entity_id, id)
	case "file":
		return r.fetchFileByRowID(ctx, entity_id, id)
	case "fqdn":
		return r.fetchFQDNByRowID(ctx, entity_id, id)
	case "fundstransfer":
		return r.fetchFundsTransferByRowID(ctx, entity_id, id)
	case "geolocation":
		return r.fetchGeoLocationByRowID(ctx, entity_id, id)
	case "identifier":
		return r.fetchIdentifierByRowID(ctx, entity_id, id)
	case "ipaddress":
		return r.fetchIPAddressByRowID(ctx, entity_id, id)
	case "ipnetrecord":
		return r.fetchIPNetRecordByRowID(ctx, entity_id, id)
	case "streetaddress":
		return r.fetchStreetAddressByRowID(ctx, entity_id, id)
	case "netblock":
		return r.fetchNetblockByRowID(ctx, entity_id, id)
	case "organization":
		return r.fetchOrganizationByRowID(ctx, entity_id, id)
	case "person":
		return r.fetchPersonByRowID(ctx, entity_id, id)
	case "phone":
		return r.fetchPhoneByRowID(ctx, entity_id, id)
	case "product":
		return r.fetchProductByRowID(ctx, entity_id, id)
	case "productrelease":
		return r.fetchProductReleaseByRowID(ctx, entity_id, id)
	case "service":
		return r.fetchServiceByRowID(ctx, entity_id, id)
	case "cloudresource":
		return r.fetchCloudResourceByRowID(ctx, entity_id, id)
	case "tlscertificate":
		return r.fetchTLSCertificateByRowID(ctx, entity_id, id)
	case "url":
		return r.fetchURLByRowID(ctx, entity_id, id)
	}

	return nil, fmt.Errorf("unhandled entity type %q", etype)
}

// DeleteEntity implements the Repository interface.
func (r *PostgresRepository) DeleteEntity(ctx context.Context, id string) error {
	eid, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}

	return r.deleteEntityByID(ctx, eid, true)
}

// deleteEntityByID deletes a single entity and (via FK CASCADE) its incident edges
// and tag mappings. It leaves the concrete asset row intact by default; if you also
// want to remove the asset row, set alsoDeleteAsset=true.
func (r *PostgresRepository) deleteEntityByID(ctx context.Context, eid int64, alsoDeleteAsset bool) error {
	// Optionally remove the concrete asset row (requires looking up its table + row_id)
	if alsoDeleteAsset {
		var id int64
		var table string
		qSel := `SELECT table_name, row_id FROM entity WHERE entity_id = @entity_id LIMIT 1`

		j := NewRowJob(ctx, qSel, pgx.NamedArgs{
			"entity_id": eid,
		}, func(row pgx.Row) error {
			return row.Scan(&table, &id)
		})

		r.rpool.Submit(j)
		if err := j.Wait(); err != nil {
			return err
		}

		if table != "" {
			j := NewExecJob(ctx, fmt.Sprintf(`DELETE FROM %s WHERE id = @row_id`, table), pgx.NamedArgs{
				"row_id": id,
			}, func(tag pgconn.CommandTag) error {
				if tag.RowsAffected() == 0 {
					return fmt.Errorf("asset row %d not found in table %s", id, table)
				}

				return nil
			})

			r.wpool.Submit(j)
			if err := j.Wait(); err != nil {
				return err
			}
		}
	}

	// Delete the entity (FKs should take care of edges, tag maps if schema has CASCADE)
	j := NewExecJob(ctx, countedDelete(`DELETE FROM entity WHERE entity_id = @entity_id`), pgx.NamedArgs{
		"entity_id": eid,
	}, func(tag pgconn.CommandTag) error {
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("entity %d not found", eid)
		}

		return nil
	})

	r.wpool.Submit(j)
	err := j.Wait()
	if err == nil {
		r.types.forget(eid)
	}

	return err
}
