import pytest
from urllib.error import HTTPError
from stillgrant.collectors import github_repo,keycloak_user,macos,patch_status,sofa

@pytest.mark.parametrize('installed,expected',[('15.7.2','FAIL'),('15.7.3','PASS'),('15.8','UNKNOWN'),('14.8','UNKNOWN'),('bad','UNKNOWN')])
def test_patch(installed,expected):
    assert patch_status(installed,{'OSVersions':[{'Latest':{'ProductVersion':'15.7.3'}}]})['status']==expected

def test_github_pagination():
    def fetch(url,*args):
        if 'collaborators' not in url:return {'private':True,'permissions':{'admin':True}},{}
        if url.endswith('page=1'):return [{'login':'Alice','role_name':'read'}],{'Link':'<next>; rel="next"'}
        return [{'login':'Bob','role_name':'admin'}],{}
    assert github_repo('lab/repo','test',fetch)['data']=={'alice':'read','bob':'admin'}

@pytest.mark.parametrize('mode',['public','no_admin','failed_page','custom_role'])
def test_github_fail_closed(mode):
    def fetch(url,*args):
        if 'collaborators' not in url:return {'private':mode!='public','permissions':{'admin':mode!='no_admin'}},{}
        if mode=='failed_page':raise HTTPError(url,403,'',{},None)
        return [{'login':'Alice','role_name':'custom'}],{}
    assert github_repo('lab/repo','test',fetch)['status']=='unknown'

def test_keycloak():
    def fetch(url,*args):return ([{'id':'session'}],{}) if url.endswith('/sessions') else ({'id':'abc','enabled':False},{})
    assert keycloak_user('http://localhost:8080','lab','abc','token',fetch)['data']=={'enabled':False,'sessions':1}
    assert keycloak_user('http://example.com','lab','abc','token',fetch)['status']=='unknown'

def test_keycloak_missing_not_verified():
    def fetch(url,*args):raise HTTPError(url,404,'',{},None)
    assert keycloak_user('https://example.com','lab','abc','token',fetch)['status']=='unknown'

def test_macos_parsing():
    responses={'/usr/sbin/spctl':'assessments enabled','/usr/bin/csrutil':'System Integrity Protection status: enabled.','/usr/bin/fdesetup':'FileVault is Off.','/usr/libexec/ApplicationFirewall/socketfilterfw':'Firewall is disabled. (State = 0)','/usr/bin/sw_vers':'15.7.2'}
    result=macos({'OSVersions':[{'Latest':{'ProductVersion':'15.7.3'}}]},lambda args:responses[args[0]],'Darwin')['data']
    assert [result[k]['status'] for k in ('gatekeeper','sip','filevault','firewall','patch')]==['PASS','PASS','FAIL','FAIL','FAIL']
    assert macos(system='Linux')['status']=='unknown'

def test_sofa_error():
    assert sofa(lambda url:({},{}))['status']=='unknown'


@pytest.mark.parametrize('phase,code',[('account',401),('sessions',403)])
def test_keycloak_failure_diagnostics(phase,code):
    def fetch(url,token):
        if phase=='account' or url.endswith('/sessions'):
            raise HTTPError(url,code,'sensitive response',{},None)
        return {'id':'abc','enabled':True},{}
    result=keycloak_user('http://127.0.0.1:8080','lab','abc','secret-token',fetch)
    assert result['status']=='unknown'
    assert result['data'] is None
    assert result['reason']==f'Keycloak {phase}: HTTP {code}'
