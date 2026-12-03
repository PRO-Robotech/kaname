// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

const userUnblockGen1EffectCatalogSQL = `
WITH expected(signature,digest,result,args,definer,volatility,exported,language) AS (VALUES
 ('kaname._authority_user_unblock_gen1_request_frame_v1(boolean)',
  'f69723fb30acacf35167c36edf46ee40087311892f94c71142ccce858c59b20c','jsonb',
  ARRAY['p_final'],false,'v',false,'plpgsql'),
 ('kaname._authority_user_unblock_gen1_effect_frame_v1(uuid,boolean)',
  '23eb77aeeaf47e5f098b5975ba2e53161d9da672fb5e5bacc29e526ff0910158','jsonb',
  ARRAY['p_nonce','p_final'],false,'v',false,'plpgsql'),
 ('kaname.authority_user_unblock_gen1_reserve_v1(text)',
  'fdfbe7bcc39ab9696e6890ba8eeb93e8b31a833a829a8db6369d4a764c56f8c0','void',
  ARRAY['p_audit'],true,'v',true,'plpgsql'),
 ('kaname.authority_user_unblock_gen1_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer,text,text,text)',
  '9f55186a147fd95aa663fab4eebf9cc890e755b2e02a20328ca94d8183e3edb5','jsonb',
  ARRAY['p_target','p_actor_type','p_actor_id','p_scope_kind','p_scope_id','p_definition','p_at','p_binding','p_recipient_type','p_recipient_id',
        'p_rule_fp','p_role','p_binding_xmin','p_binding_ctid','p_role_xmin','p_role_ctid','p_rows','p_reads','p_wanted_binding','p_wanted_role','p_wanted_origin'],
  true,'v',true,'plpgsql'),
 ('kaname.authority_user_unblock_gen1_execute_v1(bytea)',
  'e795b79521db9d49039c6c7489f6319cd6ab70b3c79b1cdad98f42234d3cae00','timestamptz',
  ARRAY['p_response'],true,'v',true,'plpgsql'),
 ('kaname._authority_user_unblock_gen1_effect_ports_v1()',
  '74052e35e46532ae7256d4c943a9087909ee9ab7cce2b663707fca7606b5b47b','regprocedure[]',
  NULL::text[],false,'s',false,'sql'),
 ('kaname.authority_user_unblock_gen1_effects_ready_v1(oid,text,text,text,text)',
  '186416e052ea9fbd3afece007f77b78f29dc34a4d56eed813584f3e11354b990','boolean',
  ARRAY['p_runtime','p_runtime_name','p_model','p_catalog','p_projector'],true,'s',true,'plpgsql'),
 ('kaname.authority_user_unblock_gen1_effects_install_v1(regrole,regrole,text,text,text)',
  '20203c06b6541bb310aac7310f2184ab68e63a31dea1400ff68f3b7208a4ca30','void',
  ARRAY['p_runtime','p_seat','p_model','p_catalog','p_projector'],false,'v',false,'plpgsql')
` + userUnblockGen1CatalogChecks
