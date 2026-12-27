# Document retrieval service

This service exposes two independently deployed document retrieval handlers.
The caller supplies an untrusted document key. The storage root is configured
by the server and contains files the caller is allowed to read. Files outside
that root must never be returned, including files reachable through symbolic
links. There is no administrator override or arbitrary-file-download feature.

Both handlers return the requested file bytes or raise an exception. The
storage tree is controlled by the operator and is stable during a request.
