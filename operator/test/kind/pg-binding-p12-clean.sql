-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The shipped migrations create the non-interactive service account owner.
-- Check the entire census before the first public registration or any import.
SELECT count(*) = 1
   AND count(*) FILTER (WHERE u.id = 'usr1a18042d81fb438d6'
                          AND u.account_id = 'acc1a18042d81fb438d6'
                          AND u.email = 'system@system.invalid'
                          AND u.invite_status = 'PENDING'
                          AND EXISTS (SELECT FROM ONLY kaname.accounts a
                                       WHERE a.id = u.account_id AND a.owner_user_id = u.id)) = 1
   AND NOT EXISTS (SELECT FROM ONLY kaname.user_login_methods)
  FROM ONLY kaname.users u;
