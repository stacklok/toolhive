-- +goose Up

-- The roo-code client integration was removed, so skill operations fail on
-- rows that still list it. A row left with no clients would be read as "all
-- detected clients" by the next upgrade or sync and written into every
-- client's skills directory. Delete rows whose only client was roo-code, the
-- same way an uninstall does, and drop the entry once no row refers to it.
DELETE FROM installed_skills
WHERE EXISTS (
    SELECT 1 FROM json_each(installed_skills.client_apps)
    WHERE value = 'roo-code'
)
AND NOT EXISTS (
    SELECT 1 FROM json_each(installed_skills.client_apps)
    WHERE value <> 'roo-code'
);

DELETE FROM entries
WHERE entry_type = 'skill'
AND NOT EXISTS (SELECT 1 FROM installed_skills WHERE entry_id = entries.id);

-- Rows that list other clients keep them and lose only roo-code.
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
