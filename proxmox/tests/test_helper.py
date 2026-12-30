import contextlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'rawstor-pve'
loader = importlib.machinery.SourceFileLoader('rawstor_pve', str(SOURCE))
spec = importlib.util.spec_from_loader(loader.name, loader)
pve = importlib.util.module_from_spec(spec)
loader.exec_module(pve)


class HelperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        for attr, child in [('INVENTORY', 'inventory'), ('CONFIG', 'config'), ('RUNTIME', 'run')]:
            path = root / child
            path.mkdir()
            mock = patch.object(pve, attr, path)
            mock.start()
            self.addCleanup(mock.stop)
        self.hostname = patch.object(pve.socket, 'gethostname', return_value='host-a')
        self.hostname.start()
        self.addCleanup(self.hostname.stop)
        self.request = {'storeid': 'test', 'operation': 'alloc', 'vmid': 100,
                        'name': None, 'size': 1048576,
                        'config': {'rawstor-location': 'mds://localhost:1234'}}

    def storage(self):
        return pve.Storage(self.request)

    def allocate(self):
        storage = self.storage()
        calls = []

        def cli(*args, **kwargs):
            calls.append(args)
            if args[:2] == ('object', 'show'):
                return subprocess.CompletedProcess(args, 66, '', '')
            # Creation can only start after the durable intent exists.
            data = json.loads(storage.file.read_text())
            self.assertEqual(data['volumes']['vm-100-disk-0']['state'], 'creating')
            return subprocess.CompletedProcess(args, 0, '{}', '')

        with patch.object(storage, 'cli', side_effect=cli):
            name = storage.allocate()
        return storage, name, calls

    def test_alloc_units_uuid_and_argv(self):
        storage, name, calls = self.allocate()
        self.assertEqual(name, 'vm-100-disk-0')
        item = storage.entry(name)
        self.assertRegex(item['uuid'], pve.UUID)
        self.assertEqual(item['size'], 1 << 30)
        args = calls[1]
        self.assertEqual(args[args.index('--chunk-size') + 1], str(1 << 30))
        self.assertEqual(args[args.index('--size') + 1], str(1 << 30))
        self.assertEqual(self.storage().entry(name), item)

    def test_bad_names_capacity_and_vmid(self):
        for name in ['../../a', 'vm-101-disk-0', 'vm-100-disk-0.raw', 'vm-100-disk-00']:
            self.request['name'] = name
            with self.assertRaises(pve.Error):
                self.storage().allocate()
        self.request['name'] = None
        for size in [0, -1, 1, 1048577, True]:
            self.request['size'] = size
            with self.assertRaises(pve.Error):
                self.storage().allocate()

    def test_collision_never_creates_or_removes(self):
        storage = self.storage()
        with patch.object(storage, 'cli', return_value=subprocess.CompletedProcess([], 0, '{}', '')) as cli:
            with self.assertRaises(pve.Error):
                storage.allocate()
            self.assertEqual(cli.call_count, 1)
        self.assertFalse(storage.file.exists())

    def test_unavailable_probe_is_not_absence(self):
        storage = self.storage()
        with patch.object(storage, 'cli', return_value=subprocess.CompletedProcess([], 69, '', '')):
            with self.assertRaises(pve.Error):
                storage.allocate()
        self.assertFalse(storage.file.exists())

    def test_failed_create_keeps_intent_no_cleanup(self):
        storage = self.storage()
        with patch.object(storage, 'cli', side_effect=[subprocess.CompletedProcess([], 66, '', ''),
                                                      pve.Error('create failed')]) as cli:
            with self.assertRaises(pve.Error):
                storage.allocate()
            self.assertEqual(cli.call_count, 2)
        storage = self.storage()
        self.assertEqual(storage.data['volumes']['vm-100-disk-0']['state'], 'creating')
        with self.assertRaises(pve.Error):
            storage.free('vm-100-disk-0')
        with self.assertRaises(pve.Error):
            storage.entry('vm-100-disk-0')

    def test_metadata_write_failure_prevents_creation(self):
        storage = self.storage()
        with patch.object(storage, 'save', side_effect=OSError('no quorum')):
            with patch.object(storage, 'cli', return_value=subprocess.CompletedProcess([], 66, '', '')) as cli:
                with self.assertRaises(OSError):
                    storage.allocate()
                self.assertEqual(cli.call_count, 1)

    def test_corrupt_metadata_location_duplicate_and_foreign(self):
        storage, name, _ = self.allocate()
        original = json.loads(storage.file.read_text())
        for change in ['location', 'vmid', 'uuid', 'duplicate', 'version']:
            data = json.loads(json.dumps(original))
            if change == 'location':
                data['location'] = 'mds://other:1234'
            elif change == 'version':
                data['version'] = 2
            elif change == 'duplicate':
                data['volumes']['vm-100-disk-1'] = data['volumes'][name].copy()
            else:
                data['volumes'][name][change] = 999 if change == 'vmid' else '../../device'
            storage.file.write_text(json.dumps(data))
            with self.assertRaises(pve.Error):
                self.storage()
        storage.file.write_text('{')
        with self.assertRaises(ValueError):
            self.storage()

    def test_path_is_pure_and_deterministic(self):
        storage, name, _ = self.allocate()
        self.request.update(operation='path', name=name)
        with patch.object(pve, 'command', side_effect=AssertionError('path activated')):
            self.assertEqual(self.storage().dispatch(), storage.path(storage.entry(name)))

    def test_resize_bytes_and_idempotence(self):
        storage, name, _ = self.allocate()
        self.request['size'] = 2 << 30
        with patch.object(storage, 'record', return_value={'size': 1 << 30}):
            with patch.object(storage, 'cli') as cli, patch.object(pve.Device, 'reload'):
                storage.resize(name)
                self.assertEqual(cli.call_args.args[-2:], ('--size', str(2 << 30)))
        with patch.object(storage, 'record', return_value={'size': 2 << 30}):
            with patch.object(storage, 'cli') as cli, patch.object(pve.Device, 'reload'):
                storage.resize(name)
                cli.assert_not_called()
        self.request['size'] = 1 << 30
        with patch.object(storage, 'record', return_value={'size': 2 << 30}):
            with self.assertRaises(pve.Error):
                storage.resize(name)

    def test_resize_rejects_remote_attachments_before_side_effects(self):
        storage, name, _ = self.allocate()
        item = storage.entry(name)
        claim = {'count': 1, 'target': storage.target(item)}
        self.request['size'] = 2 << 30
        for hosts in [('host-b',), ('host-a', 'host-b')]:
            with self.subTest(hosts=hosts):
                item['attachments'] = {host: claim.copy() for host in hosts}
                storage.save()
                before = storage.file.read_bytes()
                with patch.object(storage, 'record') as record, \
                        patch.object(storage, 'cli') as cli, \
                        patch.object(pve.Device, 'reload') as reload:
                    with self.assertRaisesRegex(pve.Error, 'other hosts'):
                        storage.resize(name)
                    record.assert_not_called()
                    cli.assert_not_called()
                    reload.assert_not_called()
                self.assertEqual(storage.file.read_bytes(), before)
                item = storage.entry(name)
        item['attachments'] = {'host-a': claim.copy()}
        storage.save()
        with patch.object(storage, 'record', return_value={'size': 1 << 30}), \
                patch.object(storage, 'cli') as cli, \
                patch.object(pve.Device, 'reload') as reload:
            storage.resize(name)
            cli.assert_called_once()
            reload.assert_called_once_with(2 << 30)

    def test_plain_locations_reject_growth_without_side_effects(self):
        for location in ['ost://localhost:1234', 'file:///srv/rawstor',
                         'ost://host-a:1234,ost://host-b:1234']:
            with self.subTest(location=location):
                self.request['storeid'] = 'plain' + str(len(location))
                self.request['config']['rawstor-location'] = location
                self.request['size'] = 1048576
                storage, name, _ = self.allocate()
                before = storage.file.read_bytes()
                self.request['size'] = 2 << 30
                with patch.object(storage, 'record', return_value={'size': 1 << 30}), \
                        patch.object(storage, 'cli') as cli, \
                        patch.object(pve.Device, 'reload') as reload:
                    with self.assertRaisesRegex(pve.Error, 'single mds://'):
                        storage.resize(name)
                    cli.assert_not_called()
                    reload.assert_not_called()
                self.assertEqual(storage.file.read_bytes(), before)

    def test_device_operations_revalidate_inventory_after_lock(self):
        storage, name, _ = self.allocate()
        original = storage.file.read_text()
        uid = storage.entry(name)['uuid']
        for operation in ['activate', 'deactivate', 'resize', 'free']:
            for change in ['creating', 'deleting', 'deleted', 'reallocated']:
                # Free can resume a deletion intent, but cannot use any other stale identity.
                if operation == 'free' and change == 'deleting':
                    continue
                with self.subTest(operation=operation, change=change):
                    storage.file.write_text(original)
                    self.request.update(operation=operation, name=name, size=2 << 30)
                    storage = self.storage()

                    @contextlib.contextmanager
                    def locked(device):
                        self.assertEqual(device.uid, uid)
                        data = json.loads(storage.file.read_text())
                        if change == 'deleted':
                            del data['volumes'][name]
                        elif change == 'reallocated':
                            data['volumes'][name]['uuid'] = pve.new_uuid()
                        else:
                            data['volumes'][name]['state'] = change
                        pve.atomic_json(storage.file, data)
                        yield

                    with patch.object(pve.Device, 'locked', locked):
                        with patch.object(pve.Device, 'attach') as attach, \
                                patch.object(pve.Device, 'detach') as detach, \
                                patch.object(pve.Device, 'reload') as reload, \
                                patch.object(pve, 'command') as command, \
                                patch.object(storage, 'save') as save:
                            with self.assertRaises(pve.Error):
                                storage.dispatch()
                            attach.assert_not_called()
                            detach.assert_not_called()
                            reload.assert_not_called()
                            command.assert_not_called()
                            save.assert_not_called()

    def test_device_operations_accept_current_ready_entry(self):
        storage, name, _ = self.allocate()
        original = storage.file.read_text()
        self.request['name'] = name
        for operation, method in [('activate', 'attach'), ('deactivate', 'detach')]:
            with self.subTest(operation=operation):
                storage.file.write_text(original)
                self.request['operation'] = operation
                storage = self.storage()

                @contextlib.contextmanager
                def locked(device):
                    data = json.loads(storage.file.read_text())
                    data['volumes'][name]['size'] = 2 << 30
                    pve.atomic_json(storage.file, data)
                    yield

                observed = []

                def mutate(device):
                    observed.append(device.item.copy())

                with patch.object(pve.Device, 'locked', locked), \
                        patch.object(pve.Device, method, mutate):
                    storage.dispatch()
                self.assertEqual(observed, [self.storage().entry(name)])
                self.assertEqual(observed[0]['size'], 2 << 30)

    def test_resize_preserves_inventory_changes_while_waiting_for_lock(self):
        storage, name, _ = self.allocate()
        self.request['size'] = 2 << 30
        other = 'vm-100-disk-1'

        @contextlib.contextmanager
        def locked(device):
            data = json.loads(storage.file.read_text())
            data['volumes'][other] = dict(data['volumes'][name], uuid=pve.new_uuid())
            pve.atomic_json(storage.file, data)
            yield

        with patch.object(pve.Device, 'locked', locked), \
                patch.object(storage, 'record', return_value={'size': 1 << 30}), \
                patch.object(storage, 'cli'), patch.object(pve.Device, 'reload'):
            storage.resize(name)
        self.assertEqual(self.storage().entry(name)['size'], 2 << 30)
        self.assertEqual(self.storage().entry(other)['state'], 'ready')

    def test_foreign_uuid_owner_blocks_every_device_mutation(self):
        storage, name, _ = self.allocate()
        device = pve.Device(storage, storage.entry(name))
        with device.locked():
            pve.atomic_json(device.owner, {'storeid': 'other', 'target': device.target})
            with patch.object(pve, 'command') as command:
                for method in [device.attach, device.detach]:
                    with self.assertRaises(pve.Error):
                        method()
                command.assert_not_called()

    def test_query_failure_keeps_owner(self):
        storage, name, _ = self.allocate()
        device = pve.Device(storage, storage.entry(name))
        with device.locked():
            pve.atomic_json(device.owner, {'storeid': storage.store, 'target': device.target})
            with patch.object(pve, 'command', return_value=subprocess.CompletedProcess([], 1, '', '')):
                with self.assertRaises(pve.Error):
                    device.detach()
            self.assertTrue(device.owner.exists())

    def test_failed_start_keeps_owner(self):
        storage, name, _ = self.allocate()
        device = pve.Device(storage, storage.entry(name))
        with device.locked(), patch.object(device, 'state', return_value='inactive'):
            with patch.object(pve, 'command', side_effect=pve.Error('start failed')):
                with self.assertRaises(pve.Error):
                    device.attach()
            self.assertTrue(device.owner.exists())

    def test_failed_stop_keeps_owner(self):
        storage, name, _ = self.allocate()
        device = pve.Device(storage, storage.entry(name))
        with device.locked():
            pve.atomic_json(device.owner, {'storeid': storage.store, 'target': device.target})
            with patch.object(device, 'state', return_value='active'), patch.object(pve, 'command'):
                with self.assertRaises(pve.Error):
                    device.detach()
            self.assertTrue(device.owner.exists())

    def test_free_failure_preserves_deletion_intent(self):
        storage, name, _ = self.allocate()
        with patch.object(pve.Device, 'detach'):
            with patch.object(storage, 'cli', return_value=subprocess.CompletedProcess([], 69, '', '')):
                with self.assertRaises(pve.Error):
                    storage.free(name)
        self.assertEqual(self.storage().entry(name, False)['state'], 'deleting')
        storage = self.storage()
        with patch.object(pve.Device, 'detach'):
            with patch.object(storage, 'cli', return_value=subprocess.CompletedProcess([], 66, '', '')):
                storage.free(name)
        self.assertFalse(self.storage().data['volumes'])

    def test_cluster_attachment_blocks_remote_free_until_deactivation(self):
        storage, name, _ = self.allocate()
        self.request.update(operation='activate', name=name)
        expected = {'host-a': {'count': 1, 'target': storage.target(storage.entry(name))}}

        def attached(device):
            self.assertEqual(self.storage().entry(name)['attachments'], expected)

        with patch.object(pve.Device, 'attach', attached):
            storage.dispatch()
            self.storage().dispatch()  # Retry must not add another reference.
        self.assertEqual(self.storage().entry(name)['attachments'], expected)
        with patch.object(pve.socket, 'gethostname', return_value='host-b'):
            remote = self.storage()
            with patch.object(remote, 'cli') as cli, patch.object(pve.Device, 'detach') as detach:
                with self.assertRaisesRegex(pve.Error, 'another host'):
                    remote.free(name)
                cli.assert_not_called()
                detach.assert_not_called()
        self.request['operation'] = 'deactivate'
        with patch.object(pve.Device, 'detach'):
            self.storage().dispatch()
            self.storage().dispatch()
        self.assertEqual(self.storage().entry(name)['attachments'], {})
        with patch.object(pve.socket, 'gethostname', return_value='host-b'):
            remote = self.storage()
            with patch.object(remote, 'cli', return_value=subprocess.CompletedProcess([], 0, '', '')), \
                    patch.object(pve.Device, 'detach'):
                remote.free(name)
        self.assertFalse(self.storage().data['volumes'])

    def test_failed_activation_reserves_attachment_and_blocks_remote_free(self):
        storage, name, _ = self.allocate()
        self.request.update(operation='activate', name=name)
        with patch.object(pve.Device, 'attach', side_effect=pve.Error('uncertain start')):
            with self.assertRaises(pve.Error):
                storage.dispatch()
        self.assertIn('host-a', self.storage().entry(name)['attachments'])
        with patch.object(pve.socket, 'gethostname', return_value='host-b'):
            remote = self.storage()
            with patch.object(remote, 'cli') as cli:
                with self.assertRaises(pve.Error):
                    remote.free(name)
                cli.assert_not_called()
        self.request['operation'] = 'deactivate'
        with patch.object(pve.Device, 'detach', side_effect=pve.Error('uncertain stop')):
            with self.assertRaises(pve.Error):
                self.storage().dispatch()
        self.assertIn('host-a', self.storage().entry(name)['attachments'])
        with patch.object(pve.Device, 'detach'):
            self.storage().dispatch()
        self.assertEqual(self.storage().entry(name)['attachments'], {})

    def test_attachment_write_failure_prevents_start_and_retains_failed_release(self):
        storage, name, _ = self.allocate()
        self.request.update(operation='activate', name=name)
        with patch.object(storage, 'save', side_effect=OSError('no quorum')), \
                patch.object(pve.Device, 'attach') as attach:
            with self.assertRaises(OSError):
                storage.dispatch()
            attach.assert_not_called()
        with patch.object(pve.Device, 'attach'):
            self.storage().dispatch()
        self.request['operation'] = 'deactivate'
        storage = self.storage()
        with patch.object(storage, 'save', side_effect=OSError('no quorum')), \
                patch.object(pve.Device, 'detach'):
            with self.assertRaises(OSError):
                storage.dispatch()
        self.assertIn('host-a', self.storage().entry(name)['attachments'])
        with patch.object(pve.Device, 'detach'):
            self.storage().dispatch()
        self.assertEqual(self.storage().entry(name)['attachments'], {})

    def test_free_only_detaches_represented_local_attachment(self):
        storage, name, _ = self.allocate()
        device = pve.Device(storage, storage.entry(name))
        with device.locked():
            pve.atomic_json(device.owner, {'storeid': storage.store, 'target': device.target})
        with patch.object(pve.Device, 'detach') as detach, patch.object(storage, 'cli') as cli:
            with self.assertRaisesRegex(pve.Error, 'not represented'):
                storage.free(name)
            detach.assert_not_called()
            cli.assert_not_called()
        self.request.update(operation='activate', name=name)
        with patch.object(pve.Device, 'attach'):
            self.storage().dispatch()
        with patch.object(storage, 'cli', return_value=subprocess.CompletedProcess([], 0, '', '')), \
                patch.object(pve.Device, 'detach') as detach:
            storage.free(name)
            detach.assert_called_once()
        self.assertFalse(self.storage().data['volumes'])

    def test_multiple_hosts_require_each_host_to_deactivate(self):
        storage, name, _ = self.allocate()
        self.request.update(operation='activate', name=name)
        with patch.object(pve.Device, 'attach'):
            self.storage().dispatch()
            with patch.object(pve.socket, 'gethostname', return_value='host-b'):
                self.storage().dispatch()
        with patch.object(storage, 'cli') as cli, patch.object(pve.Device, 'detach') as detach:
            with self.assertRaises(pve.Error):
                storage.free(name)
            cli.assert_not_called()
            detach.assert_not_called()
        self.request['operation'] = 'deactivate'
        with patch.object(pve.Device, 'detach'):
            self.storage().dispatch()
        self.assertEqual(set(self.storage().entry(name)['attachments']), {'host-b'})

    def test_unknown_or_malformed_attachments_fail_closed(self):
        storage, name, _ = self.allocate()
        original = storage.file.read_text()
        target = storage.target(storage.entry(name))
        invalid = [None, [], 'unknown', {'../host': {'count': 1, 'target': target}},
                   {'host-a': None}, {'host-a': {'count': 0, 'target': target}},
                   {'host-a': {'count': 2, 'target': target}},
                   {'host-a': {'count': True, 'target': target}},
                   {'host-a': {'count': 1, 'target': 'other'}},
                   {'host-a': {'count': 1, 'target': target, 'unknown': True}},
                   {'host-a': {'target': target}}]
        for attachments in invalid:
            with self.subTest(attachments=attachments):
                data = json.loads(original)
                data['volumes'][name]['attachments'] = attachments
                pve.atomic_json(storage.file, data)
                with self.assertRaises(pve.Error):
                    self.storage()
        data = json.loads(original)
        del data['volumes'][name]['attachments']
        pve.atomic_json(storage.file, data)
        with self.assertRaises(pve.Error):
            self.storage()

    def test_invalid_local_hostname_fails_closed(self):
        for host in ['', '../host', 'host\n', '-host', 'a' * 64, 'a.' + 'b' * 254]:
            with self.subTest(host=host), patch.object(pve.socket, 'gethostname', return_value=host):
                with self.assertRaises(pve.Error):
                    self.storage()

    def test_free_reloads_remote_attachments_after_local_lock(self):
        storage, name, _ = self.allocate()
        target = storage.target(storage.entry(name))

        @contextlib.contextmanager
        def locked(device):
            data = json.loads(storage.file.read_text())
            data['volumes'][name]['attachments']['host-b'] = {'count': 1, 'target': target}
            pve.atomic_json(storage.file, data)
            yield

        with patch.object(pve.Device, 'locked', locked), \
                patch.object(pve.Device, 'detach') as detach, patch.object(storage, 'cli') as cli:
            with self.assertRaisesRegex(pve.Error, 'another host'):
                storage.free(name)
            detach.assert_not_called()
            cli.assert_not_called()

    def test_attachment_updates_preserve_fresh_inventory(self):
        storage, name, _ = self.allocate()
        original = storage.file.read_text()
        target = storage.target(storage.entry(name))
        other = 'vm-100-disk-1'
        self.request['name'] = name
        for operation in ['activate', 'deactivate']:
            with self.subTest(operation=operation):
                storage.file.write_text(original)
                self.request['operation'] = operation
                storage = self.storage()

                @contextlib.contextmanager
                def locked(device):
                    data = json.loads(storage.file.read_text())
                    item = data['volumes'][name]
                    item['attachments']['host-b'] = {'count': 1, 'target': target}
                    if operation == 'deactivate':
                        item['attachments']['host-a'] = {'count': 1, 'target': target}
                    data['volumes'][other] = dict(item, uuid=pve.new_uuid(), attachments={})
                    pve.atomic_json(storage.file, data)
                    yield

                with patch.object(pve.Device, 'locked', locked), \
                        patch.object(pve.Device, 'attach'), patch.object(pve.Device, 'detach'):
                    storage.dispatch()
                current = self.storage()
                self.assertIn('host-b', current.entry(name)['attachments'])
                self.assertEqual('host-a' in current.entry(name)['attachments'], operation == 'activate')
                self.assertEqual(current.entry(other)['attachments'], {})

    def test_environment_literal_and_no_inherited_secrets(self):
        with patch.dict(os.environ, {'RAWSTOR_OPTS_INSECURE': '1', 'RAWSTOR_TLS_KEY': 'secret'}):
            self.assertNotIn('RAWSTOR_TLS_KEY', self.storage().env)
        if os.geteuid() != 0:
            self.skipTest('valid root ownership requires root')
        file = pve.CONFIG / 'test.env'
        file.write_text('RAWSTOR_TLS_KEY=/a/key\nRAWSTOR_OPTS_RAWIO=libc\n')
        self.assertEqual(self.storage().env['RAWSTOR_TLS_KEY'], '/a/key')
        for content in ['RAWSTOR_OPTS_INSECURE=1', 'PATH=/bad', 'RAWSTOR_TLS_KEY="quoted"']:
            file.write_text(content)
            with self.assertRaises(pve.Error):
                self.storage()

    def test_cli_uses_argv_and_insecure_is_explicit(self):
        storage = self.storage()
        with patch.object(pve, 'command') as command:
            storage.cli('object', 'show', 'mds://host/id')
            self.assertEqual(command.call_args.args[0],
                             ['/usr/bin/rawstor', '--bytes', 'object', 'show', 'mds://host/id'])
        storage.insecure = True
        with patch.object(pve, 'command') as command:
            storage.cli('object', 'show', 'mds://host/id')
            self.assertEqual(command.call_args.args[0][2], '--insecure')

    def test_start_argv_and_environment_file_no_secret_arguments(self):
        storage, name, _ = self.allocate()
        device = pve.Device(storage, storage.entry(name))
        (pve.CONFIG / 'test.env').write_text('RAWSTOR_TLS_KEY=/secret/key\n')
        with device.locked(), patch.object(device, 'state', return_value='inactive'):
            with patch.object(pve, 'command', side_effect=pve.Error('start failed')) as command:
                with self.assertRaises(pve.Error):
                    device.attach()
                args = command.call_args.args[0]
                self.assertIn('Type=notify', args)
                self.assertIn('User=rawstor', args)
                self.assertIn('RuntimeDirectoryMode=0700', args)
                self.assertIn('RuntimeDirectoryPreserve=yes', args)
                self.assertIn('EnvironmentFile=' + str(pve.CONFIG / 'test.env'), args)
                self.assertNotIn('/secret/key', ' '.join(args))
                self.assertEqual(args[-3:], ['--num-queues', '1', device.target])
                self.assertNotIn('--insecure', args)

    def test_detach_deletes_vdpa_before_stopping_and_forgetting(self):
        storage, name, _ = self.allocate()
        device = pve.Device(storage, storage.entry(name))
        device.vdpa = Path(self.tmp.name) / 'vdpa'
        device.vdpa.mkdir()
        with device.locked():
            pve.atomic_json(device.owner, {'storeid': storage.store, 'target': device.target})
            calls = []

            def run(args, **kwargs):
                self.assertTrue(device.owner.exists())
                calls.append(args)
                if args[0] == 'vdpa':
                    device.vdpa.rmdir()
                return subprocess.CompletedProcess(args, 0, '', '')

            with patch.object(device, 'state', side_effect=['active', 'inactive']):
                with patch.object(pve, 'command', side_effect=run):
                    device.detach()
            self.assertEqual(calls, [['vdpa', 'dev', 'del', device.uid],
                                     ['systemctl', 'stop', device.unit]])
            self.assertFalse(device.owner.exists())

    def test_environment_rejects_nonroot_and_writable(self):
        file = pve.CONFIG / 'test.env'
        file.write_text('RAWSTOR_TLS_KEY=/key\n')
        file.chmod(0o666)
        with self.assertRaises(pve.Error):
            self.storage()

    def test_command_executes_fake_tool_without_shell(self):
        tool = Path(self.tmp.name) / 'fake-tool'
        tool.write_text('#!/usr/bin/python3\nimport json, os, sys\n'
                        'print(json.dumps({"args": sys.argv[1:], "marker": os.environ.get("MARKER")}))\n')
        tool.chmod(0o700)
        result = pve.command([str(tool), 'literal;$(never-run)', 'with space'], {'MARKER': 'safe'})
        self.assertEqual(json.loads(result.stdout),
                         {'args': ['literal;$(never-run)', 'with space'], 'marker': 'safe'})

    def test_status_physical_values(self):
        self.request['operation'] = 'status'
        with patch.object(pve.Storage, 'record', return_value={'total': 10, 'available': 7, 'used': 3}):
            self.assertEqual(self.storage().dispatch(), [10, 7, 3, 1])


if __name__ == '__main__':
    unittest.main()
