# pylint: disable=protected-access
from json import dumps

from riskdb.api import main


def test_remote_file_name_strips_instance_suffix():
    assert main._remote_file_name('2026-12-19_web01_ab12cd.txt') == '2026-12-19_web01.txt'


def test_remote_file_name_strips_sync_suffix():
    assert main._remote_file_name('2026-12-19_web01_ab12cd.txt.def01234.sync') == '2026-12-19_web01.txt'


def test_report_instance_id_is_six_lowercase_hex():
    assert len(main.REPORT_INSTANCE_ID) == 6
    assert all(c in '0123456789abcdef' for c in main.REPORT_INSTANCE_ID)


def test_report_prefix_format():
    prefix = main._report_prefix()
    date, hostname = prefix.rsplit('_', 1)
    assert len(date) == 10
    assert date[4] == '-' and date[7] == '-'
    assert hostname == main.REPORT_HOSTNAME


def test_safe_comment():
    assert main._safe_comment('Form abuse') == 'Form abuse'
    assert main._safe_comment('null') == ''
    assert main._safe_comment('a<b>c') == 'abc'


def test_legitimate_ja4():
    assert main._legitimate_ja4('t13d3112h2_e8f1e7e78f70_9c4a419d3a15') == 't13d3112h2_e8f1e7e78f70_9c4a419d3a15'
    assert main._legitimate_ja4('invalid') == ''


def _write_report(local_dir, ip='1.1.1.1', cat='bot'):
    out_file = local_dir / f'{main._report_prefix()}_{main.REPORT_INSTANCE_ID}.txt'
    r = {'ip': ip, 'cat': cat, 'time': 123, 'token': '', 'by': '', 'an': 0, 'cmt': '', 'ja4': '', 'ua': ''}
    with open(out_file, 'a', encoding='utf-8') as f:
        f.write(dumps(r) + '\n')

    return out_file


def test_sync_flushes_reports(monkeypatch, tmp_path):
    local_dir = tmp_path / 'local'
    local_dir.mkdir()
    remote_dir = tmp_path / 'share'
    remote_dir.mkdir()
    monkeypatch.setattr(main, 'REPORT_LOCAL_DIR', local_dir)
    monkeypatch.setattr(main, 'REPORT_DIR', remote_dir)

    _write_report(local_dir)
    main._sync_reports()

    assert not list(local_dir.iterdir())
    remote_files = list(remote_dir.glob('*.txt'))
    assert len(remote_files) == 1
    assert remote_files[0].name == f'{main._report_prefix()}.txt'
    assert '1.1.1.1' in remote_files[0].read_text()


def test_sync_keeps_file_when_share_down(monkeypatch, tmp_path):
    local_dir = tmp_path / 'local'
    local_dir.mkdir()
    monkeypatch.setattr(main, 'REPORT_LOCAL_DIR', local_dir)
    # parent dir missing -> open() raises FileNotFoundError (an OSError)
    monkeypatch.setattr(main, 'REPORT_DIR', tmp_path / 'missing' / 'share')

    _write_report(local_dir)
    main._sync_reports()

    assert len(list(local_dir.iterdir())) == 1
    assert list(local_dir.iterdir())[0].name.endswith('.sync')


def test_sync_retries_after_recovery(monkeypatch, tmp_path):
    local_dir = tmp_path / 'local'
    local_dir.mkdir()
    monkeypatch.setattr(main, 'REPORT_LOCAL_DIR', local_dir)
    monkeypatch.setattr(main, 'REPORT_DIR', tmp_path / 'missing' / 'share')

    _write_report(local_dir, '1.1.1.1', 'bot')
    main._sync_reports()
    assert len(list(local_dir.iterdir())) == 1

    _write_report(local_dir, '2.2.2.2', 'attack')
    main._sync_reports()
    assert len(list(local_dir.iterdir())) == 2

    remote_dir = tmp_path / 'share'
    remote_dir.mkdir()
    monkeypatch.setattr(main, 'REPORT_DIR', remote_dir)
    main._sync_reports()

    assert not list(local_dir.iterdir())
    remote_files = list(remote_dir.glob('*.txt'))
    assert len(remote_files) == 1
    content = remote_files[0].read_text()
    assert '1.1.1.1' in content and '2.2.2.2' in content
