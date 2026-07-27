from __future__ import annotations

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def repo_root() -> Path:
    """The real repo root -- used to validate the checked-in sample policies."""
    return REPO_ROOT


@pytest.fixture
def raw_settings_catalog_item() -> dict:
    """A raw (un-normalized) Graph configurationPolicies item, as it would
    come back from GET .../configurationPolicies/{id}, with volatile fields
    and out-of-order settings -- the input side of the normalize round trip."""
    return {
        "id": "11111111-1111-1111-1111-111111111111",
        "name": "Test Profile",
        "description": "A test profile.",
        "platforms": "windows10",
        "technologies": "mdm",
        "createdDateTime": "2026-01-01T00:00:00Z",
        "lastModifiedDateTime": "2026-06-01T00:00:00Z",
        "version": 3,
        "settingCount": 2,
        "isAssigned": True,
        "roleScopeTagIds": ["0"],
        "settings": [
            {
                "id": "1",
                "settingInstance": {
                    "@odata.type": "#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance",
                    "settingDefinitionId": "zzz_setting",
                    "choiceSettingValue": {
                        "@odata.type": "#microsoft.graph.deviceManagementConfigurationChoiceSettingValue",
                        "value": "zzz_setting_1",
                        "children": [],
                    },
                },
            },
            {
                "id": "0",
                "settingInstance": {
                    "@odata.type": "#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance",
                    "settingDefinitionId": "aaa_setting",
                    "choiceSettingValue": {
                        "@odata.type": "#microsoft.graph.deviceManagementConfigurationChoiceSettingValue",
                        "value": "aaa_setting_1",
                        "children": [],
                    },
                },
            },
        ],
    }


@pytest.fixture
def raw_assignments() -> list[dict]:
    return [
        {
            "id": "11111111-1111-1111-1111-111111111111_22222222-2222-2222-2222-222222222222",
            "target": {
                "@odata.type": "#microsoft.graph.groupAssignmentTarget",
                "groupId": "22222222-2222-2222-2222-222222222222",
            },
        }
    ]
