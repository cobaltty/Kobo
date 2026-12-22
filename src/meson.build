pkgdatadir = get_option('prefix') / get_option('datadir') / meson.project_name()
moduledir = pkgdatadir / 'kobo'
python = import('python')

conf = configuration_data()
conf.set('PYTHON', python.find_installation('python3').full_path())
conf.set('VERSION', meson.project_version())
conf.set('localedir', get_option('prefix') / get_option('localedir'))
conf.set('pkgdatadir', pkgdatadir)

configure_file(
  input: 'kobo.in',
  output: 'kobo',
  configuration: conf,
  install: true,
  install_dir: get_option('bindir'),
  install_mode: 'r-xr-xr-x'
)

install_data(
  'server.py',
  rename: 'kobo-server',
  install_dir: get_option('bindir'),
  install_mode: 'r-xr-xr-x'
)

kobo_sources = [
  '__init__.py',
  'kobo.py',
  'kobo.ui',
  'server.py',
  'welcome.py',
]

install_data(kobo_sources, install_dir: moduledir)
