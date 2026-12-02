"""Historical Apple records are factual reference data; endpoints remain controlled inputs."""
from pathlib import Path
from stillgrant.evidence import load
from stillgrant.collectors import patch_status

def test_historical_apple_release_order():
    ref=load(Path(__file__).parents[1]/'research/apple-releases.json')
    releases=[r for r in ref['releases'] if r['branch']=='Sequoia']
    assert releases[0]['date'] < releases[1]['date']
    feed={'OSVersions':[{'Latest':{'ProductVersion':releases[1]['version']}}]}
    assert patch_status(releases[0]['version'],feed)['status']=='FAIL'
    assert patch_status(releases[1]['version'],feed)['status']=='PASS'
