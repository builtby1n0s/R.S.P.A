with RSPA_Format; use RSPA_Format;
with Records;
with Sodium_Provider;
with System.Storage_Elements;

package body Record_ABI is
   use type System.Address, Size, Status, Byte;
   use System.Storage_Elements;
   pragma Compile_Time_Error (System.Storage_Unit /= 8 or else Byte'Size /= 8,
                              "record ABI requires octets");
   pragma Compile_Time_Error (Bytes'Alignment /= 1 or else Size'Size /= System.Address'Size,
                              "unexpected buffer or size_t representation");
   procedure Abort_Process with Import, Convention => C, External_Name => "abort", No_Return;

   type Region is record
      Base : Ptr;
      Count : Size;
   end record;
   type Regions is array (Positive range <>) of Region;

   function Missing (Address : Ptr; Count : Size) return Boolean is
     (Count /= 0 and then Address = System.Null_Address);

   function Overlap (A, B : Region) return Boolean is
      X : constant Integer_Address := To_Integer (A.Base);
      Y : constant Integer_Address := To_Integer (B.Base);
   begin
      if A.Count = 0 or else B.Count = 0 or else X = 0 or else Y = 0 then
         return False;
      elsif X <= Y then
         return Size (Y - X) < A.Count;
      else
         return Size (X - Y) < B.Count;
      end if;
   end Overlap;

   function Disjoint_From (R : Region; Others_Used : Regions) return Boolean is
     (for all B of Others_Used => not Overlap (R, B));

   --  Even a zero-length foreign view has a live backing address. GCC may
   --  lower an empty array operation to a call of the C memory routines.
   function View_Address (Base : Ptr; Count : Size; Empty : Ptr) return Ptr is
     (if Count = 0 then Empty else Base);

   function Check_Outer (MAC, AD : Ptr; AD_Len : Size; Wire : Ptr; Wire_Len : Size)
     return Status is
      Empty : aliased Byte := 0;
   begin
      if MAC = System.Null_Address or else Wire = System.Null_Address
        or else Wire_Len not in Size (Record_Size'First) .. Size (Record_Size'Last)
        or else AD_Len > Max_AAD or else Missing (AD, AD_Len)
      then
         return -1;
      end if;
      declare
         K : constant Key with Import, Address => MAC;
         A : constant Bytes (1 .. Natural (AD_Len)) with Import,
           Address => View_Address (AD, AD_Len, Empty'Address);
         R : constant Bytes (1 .. Natural (Wire_Len)) with Import,
           Address => View_Address (Wire, Wire_Len, Empty'Address);
         Valid : Boolean;
      begin
         if R (1) /= Version then
            return -1;
         end if;
         Records.Check_Outer (K, A, R, Valid);
         return (if Valid then 0 else -1);
      end;
   exception
      when others => Abort_Process;
   end Check_Outer;

   function Open_Private (Enc, MAC, AD : Ptr; AD_Len : Size; Wire : Ptr; Wire_Len : Size;
                          Work : Ptr; Work_Len : Size) return Status is
      Empty : aliased Byte := 0;
   begin
      declare
         Inputs : constant Regions := ((Enc, Key'Length), (MAC, Key'Length),
                                       (AD, AD_Len), (Wire, Wire_Len));
      begin
         if Work_Len > Max_Text or else Missing (Work, Work_Len)
           or else not Disjoint_From ((Work, Work_Len), Inputs)
         then
            return -1;
         end if;
         declare
            W : Bytes (1 .. Natural (Work_Len)) with Import,
              Address => View_Address (Work, Work_Len, Empty'Address);
         begin
            if Enc = System.Null_Address or else MAC = System.Null_Address
              or else Missing (AD, AD_Len) or else AD_Len > Max_AAD
              or else Wire = System.Null_Address or else Wire_Len /= Work_Len + Overhead
            then
               Sodium_Provider.Erase (W);
               return -1;
            end if;
            declare
               E : constant Key with Import, Address => Enc;
               K : constant Key with Import, Address => MAC;
               A : constant Bytes (1 .. Natural (AD_Len)) with Import,
                 Address => View_Address (AD, AD_Len, Empty'Address);
               R : constant Bytes (1 .. Natural (Wire_Len)) with Import,
                 Address => View_Address (Wire, Wire_Len, Empty'Address);
               Count : Natural;
               OK : Boolean;
            begin
               Records.Open_Private (E, K, A, R, W, Count, OK);
               return (if OK and then Count = Natural (Work_Len) then 0 else -1);
            end;
         end;
      end;
   exception
      when others => Abort_Process;
   end Open_Private;

   function Open_Record
     (Enc, MAC, AD : Ptr; AD_Len : Size; Wire : Ptr; Wire_Len : Size;
      Scratch : Ptr; Scratch_Cap : Size; Dest : Ptr; Dest_Cap : Size;
      Written : access Size) return Status is
      Empty : aliased Byte := 0;
   begin
      declare
         Inputs : constant Regions := ((Enc, Key'Length), (MAC, Key'Length),
                                       (AD, AD_Len), (Wire, Wire_Len));
         Work : constant Region := (Scratch, Scratch_Cap);
         Output : constant Region := (Dest, Dest_Cap);
         Cap : constant Size := Size'Min (Dest_Cap, Max_Text);
         Has_Count : constant Boolean := Written /= null;
         Count_View : constant Region :=
           ((if Has_Count then Written.all'Address else System.Null_Address), Size'Size / 8);
         Wipeable : constant Boolean := Scratch_Cap <= Max_Text
           and then not Missing (Scratch, Scratch_Cap)
           and then Disjoint_From (Work, Inputs) and then not Overlap (Work, Output)
           and then not Overlap (Work, Count_View);
         Count_OK : constant Boolean := Has_Count and then Disjoint_From (Count_View, Inputs)
           and then not Overlap (Count_View, Work) and then not Overlap (Count_View, Output);
      begin
         if Count_OK then
            Written.all := 0;
         end if;
         if not Wipeable then
            return -1;
         end if;
         declare
            W : Bytes (1 .. Natural (Scratch_Cap)) with Import,
              Address => View_Address (Scratch, Scratch_Cap, Empty'Address);
         begin
            if not Count_OK or else not Disjoint_From (Output, Inputs)
              or else Enc = System.Null_Address or else MAC = System.Null_Address
              or else AD_Len > Max_AAD or else Wire_Len > Size (Record_Size'Last)
              or else Missing (AD, AD_Len) or else Missing (Wire, Wire_Len)
              or else Missing (Dest, Cap)
            then
               Sodium_Provider.Erase (W);
               return -1;
            end if;
            declare
               E : constant Key with Import, Address => Enc;
               K : constant Key with Import, Address => MAC;
               A : constant Bytes (1 .. Natural (AD_Len)) with Import,
                 Address => View_Address (AD, AD_Len, Empty'Address);
               R : constant Bytes (1 .. Natural (Wire_Len)) with Import,
                 Address => View_Address (Wire, Wire_Len, Empty'Address);
               D : Bytes (1 .. Natural (Cap)) with Import,
                 Address => View_Address (Dest, Cap, Empty'Address);
               Count : Natural;
               OK : Boolean;
            begin
               Records.Open_Record (E, K, A, R, W, D, Count, OK);
               Written.all := Size (Count);
               return (if OK then 0 else -1);
            end;
         end;
      end;
   exception
      when others => Abort_Process;
   end Open_Record;

   function Seal_Record
     (Enc, MAC, IV, AD : Ptr; AD_Len : Size; Message : Ptr; Message_Len : Size;
      Dest : Ptr; Dest_Cap : Size; Written : access Size) return Status is
      Empty : aliased Byte := 0;
   begin
      declare
         Inputs : constant Regions := ((Enc, Key'Length), (MAC, Key'Length), (IV, Nonce'Length),
                                       (AD, AD_Len), (Message, Message_Len));
         Output : constant Region := (Dest, Dest_Cap);
         Cap : constant Size := Size'Min (Dest_Cap, Size (Record_Size'Last));
      begin
         if Written = null or else not Disjoint_From ((Written.all'Address, Size'Size / 8), Inputs)
           or else Overlap ((Written.all'Address, Size'Size / 8), Output)
         then
            return -1;
         end if;
         Written.all := 0;
         --  Only a bounded, disjoint output descriptor can be wiped safely.
         if not Disjoint_From (Output, Inputs) or else Missing (Dest, Cap)
         then
            return -1;
         end if;
         if Enc = System.Null_Address or else MAC = System.Null_Address or else IV = System.Null_Address
           or else AD_Len > Max_AAD or else Message_Len > Max_Text
           or else Missing (AD, AD_Len) or else Missing (Message, Message_Len)
         then
            declare
               D : Bytes (1 .. Natural (Cap)) with Import,
                 Address => View_Address (Dest, Cap, Empty'Address);
            begin
               Sodium_Provider.Erase (D);
            end;
            return -1;
         end if;
         declare
            E : constant Key with Import, Address => Enc;
            K : constant Key with Import, Address => MAC;
            N : constant Nonce with Import, Address => IV;
            A : constant Bytes (1 .. Natural (AD_Len)) with Import,
              Address => View_Address (AD, AD_Len, Empty'Address);
            M : constant Bytes (1 .. Natural (Message_Len)) with Import,
              Address => View_Address (Message, Message_Len, Empty'Address);
            D : Bytes (1 .. Natural (Cap)) with Import,
              Address => View_Address (Dest, Cap, Empty'Address);
            Count : Natural;
            OK : Boolean;
         begin
            Records.Seal_Record (E, K, N, A, M, D, Count, OK);
            Written.all := Size (Count);
            return (if OK then 0 else -1);
         end;
      end;
   exception
      when others => Abort_Process;
   end Seal_Record;
end Record_ABI;
