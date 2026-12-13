"""PyInstaller desktop entry point."""

from multiprocessing import freeze_support

if __name__ == "__main__":
    freeze_support()
    from sentinel.desktop import main

    raise SystemExit(main())
