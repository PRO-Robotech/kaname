// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package relverdict

import "strings"

// MembershipAccount needs SQL expressions from the query builder. Native
// ownership comes from the resource row. External ownership includes the
// registered project and account edges when the mirror omits its parents.
// Reserve the membership_ alias prefix for this fragment so that a caller's
// correlated object coordinate is still visible inside the lookup.
func MembershipAccount(objectType, objectID string) string {
	return strings.NewReplacer("@type", objectType, "@id", objectID).Replace(`
(CASE
 WHEN @type IN ('cluster','iam_cluster','iam_user','user','iam_fgaproxy') THEN NULL
 WHEN @type IN ('account','project','group','iam_group','service_account','iam_service_account','iam_role','iam_access_binding')
      THEN kaname.authority_policy_object_account(@type,@id)
 WHEN @type='membership' THEN (
   SELECT membership_row.account_id FROM ONLY kaname.memberships membership_row WHERE membership_row.id=@id
 )
 ELSE (
   SELECT CASE WHEN count(DISTINCT membership_account.id)=1 THEN min(membership_account.id) END
     FROM kaname.catalog_resource membership_catalog
     JOIN ONLY kaname.resource_mirror membership_mirror
       ON membership_mirror.object_type=membership_catalog.dotted AND membership_mirror.object_id=@id
     CROSS JOIN LATERAL (
         SELECT array_remove(array_agg(DISTINCT membership_parent.parent_id)
                    FILTER (WHERE membership_parent.parent_type='project'),NULL) projects,
                array_remove(array_agg(DISTINCT membership_parent.parent_id)
                    FILTER (WHERE membership_parent.parent_type='account'),NULL) accounts
           FROM ONLY kaname.resource_parent_edge membership_parent
          WHERE membership_parent.object_type=membership_catalog.object_type
            AND membership_parent.object_id=membership_mirror.object_id
     ) membership_edges
     LEFT JOIN ONLY kaname.projects membership_project
       ON membership_project.id=coalesce(nullif(membership_mirror.parent_project_id,''),membership_edges.projects[1])
     JOIN ONLY kaname.accounts membership_account
       ON membership_account.id=coalesce(membership_project.account_id,nullif(membership_mirror.parent_account_id,''),membership_edges.accounts[1])
    WHERE membership_catalog.object_type=@type
      AND membership_catalog.module<>'iam'
      AND (coalesce(nullif(membership_mirror.parent_project_id,''),membership_edges.projects[1]) IS NULL OR membership_project.id IS NOT NULL)
      AND membership_mirror.parent_account_id IN ('',membership_account.id)
      AND (membership_edges.accounts IS NULL OR membership_edges.accounts=ARRAY[membership_account.id])
      AND (membership_edges.projects IS NULL OR membership_edges.projects=ARRAY[membership_project.id])
 )
 END)`)
}

// membershipAllowed keeps standalone and non-human grants. CASE avoids
// resolving account coordinates for principals that have no membership gate.
func membershipAllowed(subject, account string) string {
	return "(CASE WHEN starts_with(" + subject + ",'user:') THEN " +
		"coalesce(kaname.membership_access_allowed(" + account + ",substr(" + subject + ",6)),true) ELSE true END)"
}

func bindingMembershipAccount(targetAccount, binding string) string {
	return "CASE WHEN " + binding + ".scope=1 THEN NULL ELSE coalesce(" + targetAccount +
		",kaname.authority_policy_object_account(" + binding + ".resource_type," + binding + ".resource_id)) END"
}

func grantMembershipAllowed(subject, targetAccount string) string {
	return "(bs.subject_type='system_class' OR " + membershipAllowed(subject, bindingMembershipAccount(targetAccount, "b")) + ")"
}

func factMembershipAccount(targetAccount string) string {
	return "CASE WHEN f.object_type='cluster' OR starts_with(f.subject,'system_class:') THEN NULL ELSE coalesce(" +
		targetAccount + "," + MembershipAccount("f.object_type", "f.object_id") + ") END"
}

func factMembershipAllowed(subject, targetAccount string) string {
	return membershipAllowed(subject, factMembershipAccount(targetAccount))
}
