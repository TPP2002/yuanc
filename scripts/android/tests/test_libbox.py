import hashlib
import json
import os
import socket
import zipfile
from pathlib import Path

import build_libbox
import gradle
import pytest
import toolchain


def digest(data):
    return hashlib.sha256(data).hexdigest()


def archive(path, entries):
    with zipfile.ZipFile(path, 'w') as z:
        for name, data in entries.items():
            z.writestr(name, data)


def test_cache_env(monkeypatch, tmp_path):
    monkeypatch.setenv('YC_ANDROID_TOOLCHAIN', str(tmp_path))
    assert toolchain.cache_root() == tmp_path


@pytest.mark.skipif(os.name != 'nt', reason='Windows default')
def test_cache_windows(monkeypatch):
    monkeypatch.delenv('YC_ANDROID_TOOLCHAIN', raising=False)
    assert toolchain.cache_root() == Path(r'C:\yc-tc')


def test_fetch(tmp_path):
    source = tmp_path / 'source'
    source.write_bytes(b'hello')
    dest = tmp_path / 'out'
    toolchain.fetch(source.as_uri(), 5, digest(b'hello'), dest)
    assert dest.read_bytes() == b'hello'
    assert not list(tmp_path.glob('*.part-*'))


@pytest.mark.parametrize('size,sha', [(5, '0' * 64), (6, digest(b'hello'))])
def test_fetch_bad(tmp_path, size, sha):
    source = tmp_path / 'source'
    source.write_bytes(b'hello')
    dest = tmp_path / 'out'
    with pytest.raises(toolchain.ToolchainError, match='校验不符'):
        toolchain.fetch(source.as_uri(), size, sha, dest)
    assert not dest.exists()
    assert not list(tmp_path.glob('*.part-*'))


def test_fetch_cached(tmp_path, monkeypatch):
    dest = tmp_path / 'out'
    dest.write_bytes(b'hello')
    monkeypatch.setattr(toolchain.urllib.request, 'urlopen', lambda *a, **k: pytest.fail('download'))
    toolchain.fetch('unused', 5, digest(b'hello'), dest)


def test_unpack_strip(tmp_path):
    src = tmp_path / 'a.zip'
    archive(src, {'top/file': 'ok'})
    dest = tmp_path / 'dest'
    toolchain.unpack(src, dest, lambda p: (p / 'file').exists())
    assert (dest / 'file').read_text() == 'ok'


def test_unpack_skip(tmp_path):
    dest = tmp_path / 'dest'
    dest.mkdir()
    (dest / 'file').write_text('existing')
    toolchain.unpack(tmp_path / 'missing', dest, lambda p: (p / 'file').exists())
    assert (dest / 'file').read_text() == 'existing'


def test_unpack_replace(tmp_path):
    src = tmp_path / 'a.zip'
    archive(src, {'top/file': 'new'})
    dest = tmp_path / 'dest'
    dest.mkdir()
    (dest / 'old').touch()
    toolchain.unpack(src, dest, lambda p: (p / 'file').exists())
    assert not (dest / 'old').exists()
    assert (dest / 'file').read_text() == 'new'


def test_unpack_failure(tmp_path):
    src = tmp_path / 'bad.zip'
    src.write_bytes(b'bad')
    dest = tmp_path / 'dest'
    with pytest.raises(zipfile.BadZipFile):
        toolchain.unpack(src, dest, lambda p: False)
    assert not dest.exists()


@pytest.mark.parametrize('kind,files,version', [
    ('go', {'VERSION': 'go1.2\n'}, '1.2'),
    ('ndk', {'source.properties': 'Pkg.Revision = 28\n'}, '28'),
    ('platform', {'source.properties': 'AndroidVersion.ApiLevel=35\n', 'android.jar': ''}, '35'),
])
def test_markers(tmp_path, kind, files, version):
    marker = toolchain.component_marker(kind, version)
    assert not marker(tmp_path)
    for name, content in files.items():
        (tmp_path / name).write_text(content)
    assert marker(tmp_path)
    assert not toolchain.component_marker(kind, 'wrong')(tmp_path)


def test_license(tmp_path):
    toolchain.write_license(tmp_path, '24333f8a63b6825ea9c5514f83c2829b004d1fee')
    assert (tmp_path / 'licenses/android-sdk-license').read_bytes() == (
        b'\n24333f8a63b6825ea9c5514f83c2829b004d1fee'
    )


def test_lock_timeout(tmp_path):
    with (
        toolchain.file_lock(tmp_path / 'lock', timeout=1),
        pytest.raises(toolchain.ToolchainError),
        toolchain.file_lock(tmp_path / 'lock', timeout=1),
    ):
        pass


def test_ensure(tmp_path, monkeypatch):
    monkeypatch.setenv('YC_ANDROID_TOOLCHAIN', str(tmp_path / 'cache'))
    items = {}
    for name, version, files in [
        ('go', '1.2', {'top/VERSION': 'go1.2\n'}),
        ('ndk', '28', {'top/source.properties': 'Pkg.Revision = 28\n'}),
        ('platform', '35', {'top/source.properties': 'AndroidVersion.ApiLevel=35\n',
                             'top/android.jar': ''}),
        ('buildTools', '35.0.0', {'top/source.properties': 'Pkg.Revision=35.0.0\n'}),
    ]:
        src = tmp_path / f'{name}.zip'
        archive(src, files)
        data = src.read_bytes()
        items[name] = {'version': version, 'url': src.as_uri(), 'size': len(data),
                       'sha256': digest(data), 'dir': name}
    items['sdkLicense'] = 'abc'
    result = toolchain.ensure({'toolchain': items})
    for path in (result.root, result.go_root, result.sdk_root, result.ndk_root,
                 result.platform_dir, result.build_tools, result.gopath, result.gocache):
        assert path.exists()
    monkeypatch.setattr(toolchain.urllib.request, 'urlopen', lambda *a, **k: pytest.fail('download'))
    toolchain.ensure({'toolchain': items})


def test_artifact_update(tmp_path, capsys):
    path = tmp_path / 'lock.json'
    lock = {'other': {'a': 1}, 'artifact': None}
    path.write_text(json.dumps(lock))
    build_libbox.update_artifact(lock, path, 3, 'a' * 64, False)
    assert '未记录' in capsys.readouterr().out
    build_libbox.update_artifact(lock, path, 3, 'a' * 64, True)
    result = json.loads(path.read_text(encoding='utf-8'))
    assert list(result) == ['other', 'artifact']
    assert result['other'] == {'a': 1}
    assert result['artifact']['builtOn'] == 'windows-amd64'
    assert socket.gethostname() not in path.read_text(encoding='utf-8')


def test_aar_missing_abi(tmp_path):
    path = tmp_path / 'a.aar'
    archive(path, {'classes.jar': '', 'jni/arm64-v8a/libbox.so': ''})
    with pytest.raises(toolchain.ToolchainError, match='jni/x86_64/libbox.so'):
        build_libbox.validate_aar(path, 'android/arm64,android/amd64')


def test_build_tools_marker(tmp_path):
    marker = toolchain.component_marker('buildTools', '35.0.0')
    props = tmp_path / 'source.properties'
    props.write_text('# Pkg.Revision=35.0.0\nPkg.Revision=34.0.0\n')
    assert not marker(tmp_path)
    props.write_text('# Pkg.Revision=34.0.0\nPkg.Revision=35.0.0\n')
    assert marker(tmp_path)


def test_libbox_key():
    lock = toolchain.load_lock()
    key = build_libbox.libbox_key(lock, 'android/arm')
    assert key == build_libbox.libbox_key(lock, 'android/arm')
    assert key != build_libbox.libbox_key(lock, 'android/arm64')
    lock['singbox']['commit'] = 'different'
    assert key != build_libbox.libbox_key(lock, 'android/arm')


def test_ensure_aar(tmp_path, monkeypatch):
    lock = toolchain.load_lock()
    tc = type('TC', (), {'root': tmp_path})()
    out = tmp_path / 'out' / 'libbox.aar'
    key = build_libbox.libbox_key(lock, lock['singbox']['platforms'])
    out.parent.mkdir()
    out.write_bytes(b'existing')
    out.with_name('libbox.key').write_text(key)
    calls = []
    monkeypatch.setattr(build_libbox, 'build', lambda *args: calls.append(args))
    build_libbox.ensure_aar(lock, tc, None, out)
    assert out.read_bytes() == b'existing' and not calls
    out.with_name('libbox.key').write_text('old')
    cached = tmp_path / 'artifacts' / f'libbox-{key}.aar'
    cached.parent.mkdir()
    cached.write_bytes(b'cached')
    build_libbox.ensure_aar(lock, tc, None, out)
    assert out.read_bytes() == b'cached' and not calls
    assert out.with_name('libbox.key').read_text() == key
    cached.unlink()
    out.unlink()
    build_libbox.ensure_aar(lock, tc, None, out)
    assert len(calls) == 1


def test_gradle_env(tmp_path):
    names = ('ANDROID_SDK_ROOT', 'ANDROID_NDK_HOME', 'ANDROID_NDK_ROOT', 'NDK')
    tc = type('TC', (), {'sdk_root': tmp_path / 'sdk'})()
    env = gradle.gradle_env(dict.fromkeys(names, 'old'), tc, tmp_path / 'jdk')
    assert all(name not in env for name in names)
    assert env['ANDROID_HOME'] == str(tc.sdk_root)
    assert env['JAVA_HOME'] == str(tmp_path / 'jdk')
