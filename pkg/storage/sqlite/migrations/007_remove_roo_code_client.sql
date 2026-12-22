-- +goose Up

-- The roo-code client integration was removed, so skill operations fail on
-- rows that still list it. Remove it from rows that also list other clients.
--
-- Rows that list only roo-code are left as they are. An empty client list
-- means "all detected clients", so the next upgrade would write the skill into
-- every client's directory. Deleting the row would strand its project lock
-- entry. Left alone, an upgrade is rejected and an uninstall still works.
UPDATE installed_skills
SET client_apps = (
    SELECT jsonb(json_group_array(value ORDER BY key))
    FROM json_each(installed_skills.client_apps)
    WHERE value <> 'roo-code'
)
WHERE EXISTS (
    SELECT 1 FROM json_each(installed_skills.client_apps)
    WHERE value = 'roo-code'
)
AND EXISTS (
    SELECT 1 FROM json_each(installed_skills.client_apps)
    WHERE value <> 'roo-code'
);

-- +goose Down

-- No-op: the removed roo-code entries cannot be restored.
