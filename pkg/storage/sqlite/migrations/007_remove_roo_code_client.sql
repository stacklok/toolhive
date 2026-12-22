-- +goose Up

-- The roo-code client integration was removed, so skill operations fail on
-- rows that still list it. Rows left with no clients keep an empty array.
UPDATE installed_skills
SET client_apps = (
    SELECT jsonb(json_group_array(value ORDER BY key))
    FROM json_each(installed_skills.client_apps)
    WHERE value <> 'roo-code'
)
WHERE EXISTS (
    SELECT 1 FROM json_each(installed_skills.client_apps)
    WHERE value = 'roo-code'
);

-- +goose Down

-- No-op: the removed roo-code entries cannot be restored.
