-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

BEGIN;
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_group_create_install_v1(:'runtime_role'::regrole, :'executor_role'::regrole);
SELECT kaname.authority_sa_create_install_v1(:'runtime_role'::regrole, :'executor_role'::regrole);
COMMIT;

SELECT kaname.authority_sa_key_issue_install_v1(:'runtime_role'::regrole, :'executor_role'::regrole, :'bootstrap_pin');
