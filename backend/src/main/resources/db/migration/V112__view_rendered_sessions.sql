-- Rendered sessions (#1490): seeing a captured page or email as it was shown is a permission of its
-- own, audited like revealing a password; analysts and leads have it unless someone takes it away.
INSERT INTO role_permissions (role_key, action)
SELECT role_key, 'VIEW_RENDERED_SESSIONS' FROM roles WHERE role_key IN ('analyst', 'lead')
ON CONFLICT DO NOTHING;
