## [1.0.156]

- **Lighter on memory with many tabs**: pages buffered for HTTPS filtering share one memory budget. When many large pages load at once, the extra ones load normally without in-page filtering instead of using more memory, so other apps are not pushed out.
