-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

SELECT kaname.authority_protocol_enter_typed_v2(
    'accounts',ARRAY[:'writer_account'::text],
    jsonb_build_array(jsonb_build_object('kind','account','id',:'writer_account'::text)),
    'role',model_id,catalog_id,projector_version,'participant')
FROM ONLY kaname.authority_semantic_identity WHERE singleton;
