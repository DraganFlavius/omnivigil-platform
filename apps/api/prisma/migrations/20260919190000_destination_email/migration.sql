-- Rename reserved stub type to live email digest sink.
ALTER TYPE "DestinationType" RENAME VALUE 'email_disabled' TO 'email';
