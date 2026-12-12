use ironrdp_cliprdr::backend::CliprdrBackendFactory;

use crate::ServerEventSender;

pub trait CliprdrServerFactory: CliprdrBackendFactory + ServerEventSender {
    /// The largest clipboard message the server reassembles from a client, or no limit
    /// ([3.1.5.2.2.1] Reassembly of Chunked Virtual Channel Data).
    /// A client that sends a longer one is disconnected, so the limit belongs above the largest answer the backend
    /// takes.
    ///
    /// [3.1.5.2.2.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/a542bf19-1c86-4c80-ab3e-61449653abf6
    fn max_message_size(&self) -> Option<usize> {
        None
    }
}
