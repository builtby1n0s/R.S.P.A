with Interfaces.C;
with RSPA_Format; use RSPA_Format;
with Stream_Frames; use Stream_Frames;
with System;
--  Internal Rust bridge. All addresses come from live, disjoint slices.
package Stream_ABI with SPARK_Mode => Off is
   subtype U32 is Interfaces.Unsigned_32;
   subtype C_Int is Interfaces.C.int;
   procedure Reset (Value : out Chain)
     with Export, Convention => C, External_Name => "rspa_ada_stream_reset";
   function Advance_Position (Index : U32; Value : out Chain; Wire : System.Address; Size : U32) return U32
     with Export, Convention => C, External_Name => "rspa_ada_stream_advance";
   function Writable (S, Index : U32) return C_Int
     with Export, Convention => C, External_Name => "rspa_ada_stream_can_read";
   function Failed (S, Retryable : U32) return U32
     with Export, Convention => C, External_Name => "rspa_ada_stream_failure";
   function Complete_At_EOF (S : U32) return C_Int
     with Export, Convention => C, External_Name => "rspa_ada_stream_finish";
   function Parse (S, Index : U32; Data : System.Address; Size : U32; Count : access U32) return U32
     with Export, Convention => C, External_Name => "rspa_ada_stream_inspect";
   function Encode (Data : System.Address; Size, Final : U32; Output : System.Address; Capacity : U32)
     return C_Int with Export, Convention => C, External_Name => "rspa_ada_stream_encode";
end Stream_ABI;
