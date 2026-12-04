with Interfaces.C;
with System;

package Record_ABI with SPARK_Mode => Off is
   subtype Ptr is System.Address;
   subtype Size is Interfaces.C.size_t;
   subtype Status is Interfaces.C.int;

   function Check_Outer (MAC, AD : Ptr; AD_Len : Size; Wire : Ptr; Wire_Len : Size)
     return Status with Export, Convention => C, External_Name => "rspa_ada_check_outer";

   function Open_Private (Enc, MAC, AD : Ptr; AD_Len : Size; Wire : Ptr; Wire_Len : Size;
                          Work : Ptr; Work_Len : Size) return Status
     with Export, Convention => C, External_Name => "rspa_ada_open_private";

   function Open_Record
     (Enc, MAC, AD : Ptr; AD_Len : Size; Wire : Ptr; Wire_Len : Size;
      Scratch : Ptr; Scratch_Cap : Size; Dest : Ptr; Dest_Cap : Size;
      Written : access Size) return Status
     with Export, Convention => C, External_Name => "rspa_ada_open_record";

   function Seal_Record
     (Enc, MAC, IV, AD : Ptr; AD_Len : Size; Message : Ptr; Message_Len : Size;
      Dest : Ptr; Dest_Cap : Size; Written : access Size) return Status
     with Export, Convention => C, External_Name => "rspa_ada_seal_record";
end Record_ABI;
