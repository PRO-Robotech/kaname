-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Credential enrollment has already bound the runtime and executor LOGINs.
BEGIN;
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_binding_gen1_metadata_install_v1();
SELECT kaname.authority_group_gen1_metadata_install_v1();
SELECT kaname.authority_account_create_install_v1(:'runtime_role'::regrole, :'executor_role'::regrole);
COMMIT;
