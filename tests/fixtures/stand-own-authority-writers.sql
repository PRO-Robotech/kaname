-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

BEGIN;
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_group_create_install_v1(:'runtime_role'::regrole, :'executor_role'::regrole);
-- Service-account invitations use the account-creation seat to record their origin.
SELECT kaname.authority_account_create_install_v1(:'runtime_role'::regrole, :'executor_role'::regrole);
COMMIT;

-- The signed User.Update path uses this seat for ordinary and protected labels.
-- Its installer takes the drain at the start of its own transaction.
SELECT kaname.authority_metadata_user_install_v1(:'runtime_role'::regrole, :'executor_role'::regrole, true);
