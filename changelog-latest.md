## [1.0.157]

- **Performance settings**: Advanced settings → Filtering has a new Performance card. Set the memory for page filtering, how many connections are filtered at once, how many userscript requests run at once, and how many failed checks the watchdog waits for before it turns filtering off. Changes apply within a few seconds.
- **Busy moments**: a page of unknown length now falls back to 1 MB of buffer when the page filtering memory is busy, so many more pages are filtered at the same time.
