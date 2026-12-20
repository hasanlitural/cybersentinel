# Third-party software

CyberSentinel uses Qt 6 and Qt for Python (PySide6 Essentials and Shiboken).
See the accompanying LGPL-3 and GPL-3 texts for those components. These
texts do not license CyberSentinel itself. Corresponding upstream sources
are available through https://download.qt.io/archive/qt/ and
https://download.qt.io/official_releases/QtForPython/. Match versions in
the build inventory. Qt libraries remain dynamically linked. Keep the
bundle directory layout when replacing shared libraries with compatible
modified builds. Do not restrict debugging such modifications.

The standalone build collects license files available in dependency
metadata. These are an aid to review, not a complete clearance record.
Check native runtime libraries, fonts, Qt plugins, PyInstaller's bootloader
exception, Python, BLAS, scikit-learn and other components missing metadata
before redistribution. Provide corresponding sources as required alongside
public binaries. See detection.md for ATT&CK attribution.

## Native file evidence

In frozen builds, native-inventory.json records SHA-256 values of individual
PE and ELF files. A wheel match identifies the installed package whose
RECORD contains that hash. A Debian match identifies the package under
debian/ containing a copyright file. Copyright files may refer to system
license texts, copied under debian/common-licenses/. These records cover
the frozen directory before installer creation or external signing.

An empty match requires separate review. Retain CyberSentinel-MIT.txt,
Python-LICENSE.txt, the PyInstaller license and exception, detection.md,
the LGPL and GPL texts and all dependency notices with the build.
See docs/licensing.md in the source repository for verification steps.

The Beta 3 Windows build uses SQLite 3.55.0 from the public domain
[SQLite source](https://github.com/sqlite/sqlite/tree/65ceee7c97b1ec3db2c2e76a78f3c254abc1d473).
The repository includes the compilation options in packaging/build-sqlite.cmd.
Windows setup was built with [Inno Setup](https://jrsoftware.org/).

Upstream Qt 6.12.1 source references for the Beta 3 builds follow.
Check the inventory before using these references with other builds.

- https://github.com/qt/qtbase/tree/5af1a37e31a869cd6eb8a73d82e2c71a450e6634
- https://github.com/qt/qtsvg/tree/ce2d9787bf7c6e4d9ab79b33b99ebbcfec7aef00
- https://github.com/qt/qttranslations/tree/201bdab42f65751f1392b38a5f64ecccc9a0657d
- https://github.com/qtproject/pyside-pyside-setup/tree/64a6b68ee0c82fe10e73235113f6362593c33a9a
- https://github.com/qt/qtimageformats/tree/032f617fbb10c3116e1cf23b630974f9f729efd1
