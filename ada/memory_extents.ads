with Interfaces.C;
with RSPA_Format; use RSPA_Format;

--  Address arithmetic only. The ABI adapter converts a pointer to one
--  unsigned machine word before creating any imported Ada array view.
package Memory_Extents with SPARK_Mode, Pure is
   subtype Word is Interfaces.C.size_t;
   use type Word;
   type Region is record
      Base, Count : Word;
   end record;
   type Regions is array (Positive range <>) of Region;

   function Valid (R : Region) return Boolean is
     (R.Count = 0 or else (R.Base /= 0 and then R.Count - 1 <= Word'Last - R.Base));

   --  Saturation gives a conservative upper end even for an invalid extent.
   function Last_Byte (R : Region) return Word is
     (if R.Count - 1 <= Word'Last - R.Base then R.Base + (R.Count - 1) else Word'Last)
     with Ghost, Pre => R.Count /= 0;

   function Overlap (A, B : Region) return Boolean with
     Post => Overlap'Result =
       (A.Base /= 0 and then B.Base /= 0 and then A.Count /= 0 and then B.Count /= 0
        and then A.Base <= Last_Byte (B) and then B.Base <= Last_Byte (A));

   function Disjoint_From (R : Region; Others_Used : Regions) return Boolean is
     (for all B of Others_Used => not Overlap (R, B));
   function All_Valid (Input : Regions) return Boolean is
     (for all R of Input => Valid (R));

   function Bounded (R : Region; Maximum : Natural) return Boolean is
     (R.Count <= Word (Maximum) and then Valid (R));

   function Capacity (Requested : Word; Maximum : Natural) return Natural is
     (Natural (Word'Min (Requested, Word (Maximum))))
     with Post => Capacity'Result <= Maximum and then Word (Capacity'Result) <= Requested;

   function Output_Fits (R : Region; Maximum : Natural) return Boolean is
     (Valid ((R.Base, Word (Capacity (R.Count, Maximum)))));

   function Outer_Inputs (MAC, AD, Wire : Region) return Boolean is
     (Valid (MAC) and then Bounded (AD, Max_AAD) and then Valid (Wire)
      and then Wire.Count in Word (Record_Size'First) .. Word (Record_Size'Last));

   function Open_Inputs (Inputs : Regions; AD_Count, Wire_Count : Word) return Boolean is
     (All_Valid (Inputs) and then AD_Count <= Max_AAD and then Wire_Count <= Word (Record_Size'Last));

   function Exact_Size (Text, Wire : Word) return Boolean is
     (Text <= Max_Text and then Wire = Text + Overhead)
     with Post => (if Exact_Size'Result then Wire in Word (Record_Size'First) .. Word (Record_Size'Last)
                    and then Wire - Overhead = Text);

   function Seal_Inputs (Inputs : Regions; AD_Count, Text_Count : Word) return Boolean is
     (All_Valid (Inputs) and then AD_Count <= Max_AAD and then Text_Count <= Max_Text);

   Empty_Region : constant Region := (0, 0);
   function Count_Writable (Count : Region; Inputs : Regions; Output : Region;
                            Work : Region := Empty_Region) return Boolean is
     (Count.Count = Word'Size / 8 and then Valid (Count) and then Count.Base mod Word'Alignment = 0
      and then Disjoint_From (Count, Inputs) and then not Overlap (Count, Work)
      and then not Overlap (Count, Output));

   function Scratch_Writable (Work : Region; Inputs : Regions; Output, Count : Region) return Boolean is
     (Bounded (Work, Max_Text) and then Disjoint_From (Work, Inputs)
      and then not Overlap (Work, Output) and then not Overlap (Work, Count));
end Memory_Extents;
