with RSPA_Format; use RSPA_Format;
with Records;
with Sodium_Provider;
with System.Storage_Elements;
with Memory_Extents; use Memory_Extents;

package body Record_ABI is
   use type System.Address, Size, Status, Byte;
   use System.Storage_Elements;
   pragma Compile_Time_Error (System.Storage_Unit /= 8 or else Byte'Size /= 8,
                              "record ABI requires octets");
   pragma Compile_Time_Error (Bytes'Alignment /= 1 or else Size'Size /= System.Address'Size,
                              "unexpected buffer or size_t representation");
   procedure Abort_Process with Import, Convention => C, External_Name => "abort", No_Return;

   function Span (Base : Ptr; Count : Size) return Region is
     ((Size (To_Integer (Base)), Count));
   function Count_Region (Written : access Size) return Region is
     (Span ((if Written = null then System.Null_Address else Written.all'Address), Size'Size / 8));

   --  Even a zero-length foreign view has a live backing address. GCC may
   --  lower an empty array operation to a call of the C memory routines.
   function View_Address (Base : Ptr; Count : Size; Empty : Ptr) return Ptr is
     (if Count = 0 then Empty else Base);

   function Check_Outer (MAC, AD : Ptr; AD_Len : Size; Wire : Ptr; Wire_Len : Size)
     return Status is
      Empty : aliased Byte := 0;
   begin
      if not Outer_Inputs (Span (MAC, Key'Length), Span (AD, AD_Len), Span (Wire, Wire_Len)) then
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
         Inputs : constant Regions := (Span (Enc, Key'Length), Span (MAC, Key'Length),
                                       Span (AD, AD_Len), Span (Wire, Wire_Len));
      begin
         if not Scratch_Writable (Span (Work, Work_Len), Inputs, Empty_Region, Empty_Region) then
            return -1;
         end if;
         declare
            W : Bytes (1 .. Natural (Work_Len)) with Import,
              Address => View_Address (Work, Work_Len, Empty'Address);
         begin
            if not Open_Inputs (Inputs, AD_Len, Wire_Len) or else not Exact_Size (Work_Len, Wire_Len) then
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
         Inputs : constant Regions := (Span (Enc, Key'Length), Span (MAC, Key'Length),
                                       Span (AD, AD_Len), Span (Wire, Wire_Len));
         Work : constant Region := Span (Scratch, Scratch_Cap);
         Output : constant Region := Span (Dest, Dest_Cap);
         Cap : constant Size := Size (Capacity (Dest_Cap, Max_Text));
         Count_View : constant Region := Count_Region (Written);
         Wipeable : constant Boolean := Scratch_Writable (Work, Inputs, Output, Count_View);
         Count_OK : constant Boolean := Count_Writable (Count_View, Inputs, Output, Work);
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
              or else not Open_Inputs (Inputs, AD_Len, Wire_Len) or else not Output_Fits (Output, Max_Text)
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
         Inputs : constant Regions := (Span (Enc, Key'Length), Span (MAC, Key'Length), Span (IV, Nonce'Length),
                                       Span (AD, AD_Len), Span (Message, Message_Len));
         Output : constant Region := Span (Dest, Dest_Cap);
         Cap : constant Size := Size (Capacity (Dest_Cap, Record_Size'Last));
      begin
         if not Count_Writable (Count_Region (Written), Inputs, Output) then
            return -1;
         end if;
         Written.all := 0;
         --  Only a bounded, disjoint output descriptor can be wiped safely.
         if not Disjoint_From (Output, Inputs) or else not Output_Fits (Output, Record_Size'Last)
         then
            return -1;
         end if;
         if not Seal_Inputs (Inputs, AD_Len, Message_Len) then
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
