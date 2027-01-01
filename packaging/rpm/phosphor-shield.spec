# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Dennis Walter Godowsky
#
# RPM for RHEL 10 / Rocky 10 / AlmaLinux 10. Built offline from the vendored
# tarball, which carries this spec:
#   rpmbuild -ta phosphor-shield-0.2.0-vendored.tar.gz
%global debug_package %{nil}
%global app_id io.github.the_cate_tech.PhosphorShield
# The window's libraries are recommended, not required (D19): on a server without a
# desktop, or with a broken one, the terminal program must still install and run.
%global __requires_exclude_from ^%{_libexecdir}/phosphor-shield-window$

Name:           phosphor-shield
Version:        0.2.0
Release:        1%{?dist}
Summary:        Checks how safe a PC is and says what to do about it
# The programs also contain Rust crates under these licences; see THIRD-PARTY.md.
License:        GPL-3.0-or-later AND MIT AND (MIT OR Apache-2.0) AND (Unlicense OR MIT) AND Unicode-3.0
URL:            https://github.com/The-Cate-Tech/phosphor-shield
Source0:        %{url}/releases/download/v%{version}/%{name}-%{version}-vendored.tar.gz

BuildRequires:  rust >= 1.92
BuildRequires:  cargo
BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  pkgconfig(gtk4) >= 4.14
BuildRequires:  pkgconfig(libadwaita-1) >= 1.5
BuildRequires:  desktop-file-utils
BuildRequires:  libappstream-glib

Requires:       hicolor-icon-theme
Requires:       systemd
Requires:       polkit
Requires:       util-linux
Requires:       iproute
Requires:       procps-ng
# getenforce, setenforce
Requires:       libselinux-utils
Requires:       crypto-policies-scripts
Requires:       dnf
# dnf config-manager, to switch a source off
Requires:       dnf-plugins-core
Recommends:     mokutil
# Not pulled in: they'd start by themselves, and fwupd fetches from the internet (D24).
Suggests:       firewalld
Suggests:       fwupd
Recommends:     gtk4 >= 4.14
Recommends:     libadwaita >= 1.5
# GTK stops at start without it and doesn't ask for it.
Recommends:     libglvnd-gles

%description
Looks for missing security updates, known holes, open doors in the firewall,
services nobody uses, weak settings and signs of tampering, and says in plain
English what to do about each. Safe fixes show their commands first and most can
be taken back. Steps that can do real damage come with a warning and are never
run. Has a window and a terminal mode that works over SSH. No telemetry, and a
scan makes no network connection.

%prep
%autosetup

%build
make CARGO_FLAGS="--frozen --offline"

%install
%make_install PREFIX=%{_prefix}
install -dm755 %{buildroot}%{_sharedstatedir}/phosphor-shield

%check
cargo test --release --frozen --offline --workspace
%{buildroot}%{_bindir}/phosphor-shield --selftest
desktop-file-validate %{buildroot}%{_datadir}/applications/%{app_id}.desktop
appstream-util validate-relax --nonet %{buildroot}%{_metainfodir}/%{app_id}.metainfo.xml

%files
%license LICENSE THIRD-PARTY.md TRADEMARKS.md
%doc docs/CONNECTOR.md docs/WEEKLY.md README.md CHANGELOG.md DECISIONS.md PRIVACY.md SECURITY.md
%{_bindir}/phosphor-shield
%{_libexecdir}/phosphor-shield-window
%{_libexecdir}/phosphor-shield-helper
%{_datadir}/polkit-1/actions/%{app_id}.policy
%{_datadir}/applications/%{app_id}.desktop
%{_metainfodir}/%{app_id}.metainfo.xml
# Tells Phosphor Local AI that Shield is here. The folder is shared by all Phosphor apps.
%dir %{_datadir}/phosphor
%dir %{_datadir}/phosphor/tools
%{_datadir}/phosphor/tools/phosphor-shield.json
# What people and Local AI read about Shield.
%dir %{_datadir}/phosphor/guides
%{_datadir}/phosphor/guides/phosphor-shield.md
%{_mandir}/man1/phosphor-shield.1*
%{_datadir}/icons/hicolor/*/apps/%{app_id}.*
%dir %{_sharedstatedir}/phosphor-shield

%changelog
* Fri Jan 01 2027 Dennis Walter Godowsky - 0.2.0-1
- New checks: apps nobody updates, and hidden parts in apps
- Reads and fixes the screen lock on KDE Plasma, and sees SDDM's automatic login
- The update check asks PackageKit first

* Wed Dec 30 2026 Dennis Walter Godowsky - 0.1.0-1
- First release
