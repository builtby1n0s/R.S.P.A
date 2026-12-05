package body Stream_ABI is
   use type U32, C_Int, System.Address;
   procedure Abort_Process with Import, Convention => C, External_Name => "abort", No_Return;
   procedure Reset (Value : out Chain) is
   begin
      Value := First_Chain;
   exception
      when others => Abort_Process;
   end Reset;

   function Advance_Position (Index : U32; Value : out Chain; Wire : System.Address; Size : U32) return U32 is
   begin
      if Index >= Limit or else Size not in U32 (Record_Size'First) .. U32 (Record_Size'Last)
        or else Wire = System.Null_Address
      then
         return U32'Last;
      end if;
      declare
         I : Position := Position (Index);
         R : constant Bytes (1 .. Natural (Size)) with Import, Address => Wire;
      begin
         Advance (I, Value, R);
         return U32 (I);
      end;
   exception
      when others => Abort_Process;
   end Advance_Position;

   function Writable (S, Index : U32) return C_Int is
     (Boolean'Pos (S <= State'Pos (Rejected) and then Index <= Limit and then
                   Can_Read (State'Val (S), Position (Index))));
   function Failed (S, Retryable : U32) return U32 is
     (if S > State'Pos (Rejected) then State'Pos (Rejected)
      else State'Pos (On_Failure (State'Val (S), Retryable = 1)));
   function Complete_At_EOF (S : U32) return C_Int is
     (Boolean'Pos (S <= State'Pos (Rejected) and then Finish (State'Val (S))));

   function Parse (S, Index : U32; Data : System.Address; Size : U32; Count : access U32) return U32 is
   begin
      Count.all := 0;
      if Writable (S, Index) = 0 or else Size not in 5 .. Max_Text or else Data = System.Null_Address then
         return State'Pos (Rejected);
      end if;
      declare
         Payload : constant Bytes (1 .. Natural (Size)) with Import, Address => Data;
         D : constant Decision := Inspect (State'Val (S), Position (Index), Payload);
      begin
         Count.all := U32 (D.Count);
         return State'Pos (D.After);
      end;
   exception
      when others => Abort_Process;
   end Parse;

   function Encode (Data : System.Address; Size, Final : U32; Output : System.Address; Capacity : U32)
     return C_Int is
      Empty : aliased Byte := 0;
   begin
      if Capacity not in 5 .. Max_Text or else Size > Capacity - 5 or else Final > 1
        or else Output = System.Null_Address or else (Size > 0 and then Data = System.Null_Address)
      then
         return -1;
      end if;
      declare
         Input : constant Bytes (1 .. Natural (Size)) with Import,
           Address => (if Size = 0 then Empty'Address else Data);
         Payload : Bytes (1 .. Natural (Capacity)) with Import, Address => Output;
      begin
         Stream_Frames.Encode (Input, Final = 1, Payload);
         return 0;
      end;
   exception
      when others => Abort_Process;
   end Encode;
end Stream_ABI;
