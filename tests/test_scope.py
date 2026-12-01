import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from chl import scope

def _scope(txt):
    fd, p = tempfile.mkstemp(suffix=".txt"); os.write(fd, txt.encode()); os.close(fd)
    return scope.load(p)

def test_apex_cobre_subdominio():
    sc = _scope("example.com\n")
    assert scope.check(sc, "api.example.com") == "api.example.com"
    assert scope.check(sc, "example.com") == "example.com"

def test_fora_do_escopo_bloqueia():
    sc = _scope("example.com\n")
    try:
        scope.check(sc, "outro.com"); assert False, "deveria bloquear"
    except scope.ScopeError:
        pass

def test_exclusao_tem_prioridade():
    sc = _scope("example.com\n!admin.example.com\n")
    try:
        scope.check(sc, "admin.example.com"); assert False
    except scope.ScopeError:
        pass

def test_sem_escopo_bloqueia():
    try:
        scope.check(None, "x.com"); assert False
    except scope.ScopeError:
        pass

def test_cidr():
    sc = _scope("192.0.2.0/24\n")
    assert scope.check(sc, "192.0.2.55") == "192.0.2.55"
    try:
        scope.check(sc, "192.0.3.1"); assert False
    except scope.ScopeError:
        pass

def test_url_normaliza():
    sc = _scope("example.com\n")
    assert scope.check(sc, "https://api.example.com:8443/x?y=1") == "api.example.com"

if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn(); print(f"  PASS {fn.__name__}")
    print(f"\n{len(fns)} testes passaram")
